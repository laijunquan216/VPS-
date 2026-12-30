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
        self.api = self.enter_context(patch.object(base.console.Client,'__call__',side_effect=self.remote))
        self.add()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_email='',reset_day=24 WHERE id=2")
            db.execute('UPDATE servers SET last_traffic_sync_at=?',(self.now.strftime('%Y-%m-%d %H:%M:%S'),))
            db.execute('INSERT INTO nc_full_sample SELECT id,ip,last_traffic_sync_at FROM servers')
        self.form = dict(shop='shop1', origin='https://store.example.invalid',token='test-token',
                         item='item1',target='p:1',price='72',key='',name='',value='',
                         assistant=1,generative=1,test_buyers='u1')
        self.enter_context(patch.dict(os.environ,NC_SALES_AI_URL='http://127.0.0.1:1/v1/chat/completions'))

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
                                      ('嗯','好的'),('没想好呢','慢慢想')]:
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
        for i in range(170):
            self.incoming(f'第{i}次问候')
            earlier.append(self.msg.copy())
        self.incoming('我来了')
        turns=memo.merge(base.service,[],earlier,'u1',self.stamp,0,0)
        self.assertEqual(len(turns),160)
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

    def ask_trial(self,q):
        size=len(self.sent)
        self.incoming(q)
        self.step()
        self.assertEqual(len(self.sent),size+1,q)
        self.assertEqual(self.chat()['state'],'sent',q)
        return self.sent[-1]

    def test_public_account_language_and_private_values(self):
        import nc_assistant as a
        for phrase in ('普通账号能刷吗','我的账号等级够吗','你的账号是 VIP 吗','账号权益看站内规则',
                       '你刚才说你已经开通了馒头 VIP。','你开了会员，按会员账号的规则看。'):
            self.assertTrue(dialog.clean_question(a,phrase),phrase)
            self.assertIsNotNone(dialog.validate(dict(text=phrase)),phrase)
        for phrase in ('账号是abc','我的账号：abc','馒头账号:hello','普通账号为 jack','普通账号密码',
                       'VIP 账号 abc','账号等级看 test.example','会员账号 13800138000','站点账号叫test'):
            self.assertFalse(dialog.clean_question(a,phrase),phrase)
            self.assertIsNone(dialog.validate(dict(text=phrase)),phrase)
        for phrase in ('已经给你开通了会员','已开通服务器','已经为你安排发货','已锁定'):
            self.assertIsNone(dialog.validate(dict(text=phrase)),phrase)

    def test_public_account_prose_reaches_buyer(self):
        self.start()
        reply='普通账号也得看站点对账号等级和盒子的要求。'
        with patch('nc_support.complete',return_value=dict(text=reply)) as model:
            self.assertEqual(self.ask_trial('普通账号能用吗'),reply)
            self.assertEqual(model.call_count,1)
            model.return_value=dict(text='你刚才说你已经开通了馒头 VIP。')
            self.assertIn('开通',self.ask_trial('我是馒头 VIP'))
            self.assertEqual(model.call_count,2)
            self.assertIn(reply,str(model.call_args.args[2]['history']))

    def test_memory_recall_without_model_and_no_hypothetical_flip(self):
        self.start()
        with patch('nc_support.complete',return_value=None):
            self.ask_trial('我平时主要玩馒头')
            self.ask_trial('我是 VIP')
            self.ask_trial('之前用过别家的盒子')
            self.ask_trial('有教程吗')
            self.assertIn('馒头',self.ask_trial('刚才我说的那个站能用吗'))
            self.assertIn('已经开了 VIP',self.ask_trial('还记得我有没有开会员吗'))
            self.ask_trial('没开会员')
            self.ask_trial('那我开了是不是就行了')
            self.assertIn('还没开 VIP',self.ask_trial('还记得我有没有开会员吗'))
            self.ask_trial('那猫站呢')
            self.assertIn('不确定',self.ask_trial('还记得我有没有开会员吗'))

    def test_short_then_insist(self):
        self.start()
        with patch('nc_support.complete') as model:
            self.assertIn('72 元',self.ask_trial('多少钱'))
            self.assertIn('01-24',self.ask_trial('能用到啥时候'))
            short=self.ask_trial('这么短啊')
            self.assertIn('120T 满流量',short)
            self.assertNotIn('01-26',short)
            self.assertIn('01-26',self.ask_trial('有没有再长一点的'))
            model.assert_not_called()

    def test_combination_total_change_back_to_one(self):
        self.start()
        with patch('nc_support.complete') as model:
            self.assertIn('2 台',self.ask_trial('还有几台'))
            first=self.ask_trial('我要两台')
            for part in ('120T 满流量','01-24','01-26','144 元'):
                self.assertIn(part,first)
            self.assertIn('不一样',self.ask_trial('到期时间一样吗'))
            self.assertIn('144 元',self.ask_trial('一共多少钱'))
            self.assertIn('请勿下单',self.ask_trial('怎么拍'))
            one=self.ask_trial('算了，先来一台吧')
            self.assertIn('01-24',one)
            self.assertNotIn('01-26',one)
            self.assertIn('72 元',self.ask_trial('多少钱'))
            model.assert_not_called()
        with self.a.monitor.db() as db:
            for table in ('nc_orders','nc_purchase_hold','nc_purchase_prompt'):
                self.assertEqual(db.execute('SELECT count(*) FROM '+table).fetchone()[0],0)

    def test_same_date_and_stock_change_since_quote(self):
        self.start()
        with self.a.monitor.db() as db:
            db.execute('UPDATE servers SET reset_day=24')
        self.assertIn('144 元',self.ask_trial('来2台'))
        self.assertTrue(self.ask_trial('两台到期时间一样吗').startswith('一样'))
        with self.a.monitor.db() as db:
            db.execute('UPDATE servers SET reset_day=26 WHERE id=2')
        updated=self.ask_trial('总价呢')
        self.assertIn('变化',updated)
        self.assertNotIn('144',updated)
        self.assertNotIn('01-26',updated)
        self.assertIn('不够',self.ask_trial('要三台'))

    def test_quote_expiry_and_cancel(self):
        self.start()
        self.ask_trial('两台')
        self.now+=base.timedelta(minutes=16)
        self.stamp=int(self.now.timestamp()*1000)
        self.assertIn('过期',self.ask_trial('一共多少钱'))
        self.ask_trial('要两台')
        self.ask_trial('算了')
        self.assertIn('72 元',self.ask_trial('多少钱'))

    def test_quote_context_and_privacy(self):
        self.form['test_buyers']='u1,u2'
        self.start()
        self.ask_trial('要两台')
        with patch('nc_support.complete',return_value=dict(text='可以预装。')) as model:
            self.ask_trial('能预装吗')
            payload=model.call_args.args[2]
            self.assertIn('14400',str(payload['summary']))
            self.assertNotIn('/stock/',str(payload))
            self.incoming('能预装吗',buyer_user_id='u2',peer_user_id='u2',chat_id='else')
            self.step()
            self.assertNotIn('14400',str(model.call_args.args[2]['summary']))

    def test_model_may_route_quote_but_cannot_supply_values(self):
        self.start()
        self.ask_trial('来两台')
        with patch('nc_support.complete',return_value=dict(intent='bundle_total',text='合起来 1 元。',units=9)) as model:
            self.assertIn('144 元',self.ask_trial('这两份合起来得花多少大洋'))
            self.assertEqual(model.call_count,1)
            model.return_value=dict(intent='bundle_dates',text='',dates=['07-15'])
            self.assertIn('01-24',self.ask_trial('这俩能用到一块儿吗'))
        page=self.client.get('/sales/memory?id='+str(self.chat()['id']))
        self.assertEqual(page.status_code,200)
        self.assertIn('144.00 元',page.get_data(as_text=True))
        self.assertIn('01-26',page.get_data(as_text=True))

    def test_unclear_quantity_daily_price_and_no_quota_claim(self):
        self.start()
        self.assertIn('几台',self.ask_trial('来两台还是三台'))
        with self.a.monitor.db() as db:
            db.execute('DELETE FROM nc_full_sample WHERE sid=1')
        self.assertNotIn('满流量',self.ask_trial('想买两台'))
        with self.a.monitor.db() as db:
            db.execute("UPDATE server_groups SET name='VPS1000 G12' WHERE id=1")
        self.assertIn('20 天起租',self.ask_trial('想买两台'))

    def test_fragmented_count_and_total(self):
        self.start()
        self.incoming('我想要两台')
        first=self.msg.copy()
        def remote(method,path,body=None):
            result=self.remote(method,path,body)
            if 'messages' in result:
                result['messages'].append(first)
            return result
        self.api.side_effect=remote
        with patch('nc_support.complete') as model:
            self.assertIn('144 元',self.ask_trial('一共多少钱'))
            model.assert_not_called()

    def test_r10_free_changes(self):
        self.start()
        with patch('nc_support.complete') as m:
            self.assertIn('01-24',self.ask_trial('有货吗'))
            self.assertIn('120T',self.ask_trial('才这么几天啊'))
            self.assertIn('01-26',self.ask_trial('就不能给我个久点的吗'))
            self.assertIn('不够',self.ask_trial('我要三台'))
            self.assertIn('144 元',self.ask_trial('那俩加一起多少银子'))
            self.assertIn('144 元',self.ask_trial('改两台吧'))
            self.assertIn('01-24',self.ask_trial('算了算了，还是整一个'))
            m.assert_not_called()

    def test_r10_business(self):
        self.start()
        with patch('nc_support.complete',return_value=None):
            for question,expected in [('想整台刷流的机子','哪个站'),('多送几天行不','重置日'),
                                      ('能便宜点不','统一价'),('你这个跟别人家的有啥区别','预装')]:
                self.assertIn(expected,self.ask_trial(question))
        for text in ['这款不能再便宜了。','不能多送几天。','可以在闲鱼问我。发货后有图文教程。']:
            self.assertIsNotNone(dialog.validate(dict(text=text)),text)
        for text in ['不能优惠，但给你打折','能多送几天','在这里发给你教程','已付款']:
            self.assertIsNone(dialog.validate(dict(text=text)),text)

    def test_r10_handoff_burst(self):
        self.start()
        self.incoming('找 人 工')
        first=self.msg.copy()
        def remote(method,path,body=None):
            result=self.remote(method,path,body)
            if 'messages' in result:
                result['messages'].append(first)
            return result
        self.api.side_effect=remote
        with patch('nc_support.complete') as model:
            self.incoming('在吗')
            self.step()
            self.assertEqual(self.chat()['state'],'manual')
            self.incoming('有货吗')
            self.step()
            self.assertEqual(len(self.sent),1)
            model.assert_not_called()

    def test_r10_handoff_boundary(self):
        import nc_assistant as a
        msg=dict(self.msg,content='找人工',sent_at=5)
        self.assertTrue(a.requested_human([msg],'u1',4))
        self.assertFalse(a.requested_human([msg],'other',4))
        self.assertFalse(a.requested_human([msg],'u1',5))
        self.assertFalse(a.requested_human([msg,dict(msg,direction='outgoing',sent_at=6)],'u1',4))

    def test_r10_without_prior_quote_or_model(self):
        self.start()
        with patch('nc_support.complete',return_value=None):
            self.assertIn('01-24',self.ask_trial('才这么几天啊'))
            self.assertIn('01-26',self.ask_trial('就不能给我个久点的吗'))
            self.ask_trial('我馒头VIP')
            self.assertIn('馒头',self.ask_trial('有HR吗'))
            self.assertIn('已经开了 VIP',self.ask_trial('还记得我有没有开会员吗'))
            self.assertIn('取决于',self.ask_trial('120T够刷吗'))

    def test_r11_objection_date_price_and_defer(self):
        self.start()
        with patch('nc_support.complete',return_value=None):
            self.assertIn('01-24',self.ask_trial('有货吗'))
            self.assertIn('120T 满流量',self.ask_trial('24号太赶了'))
            self.assertIn('01-26',self.ask_trial('26的还有吗'))
            quote=self.ask_trial('那就26的吧多少钱')
            self.assertIn('01-26',quote)
            self.assertIn('72 元',quote)
            self.assertIn('01-26',self.ask_trial('能用到几号'))
            self.assertIn('好的',self.ask_trial('算了明天再说'))
            self.assertIn('01-24',self.ask_trial('现在有货吗'))

    def test_r11_exact_day_never_substitutes(self):
        self.start()
        with patch('nc_support.complete',return_value=None):
            self.assertIn('没货',self.ask_trial('25号的还有吗'))
            self.assertIn('不足',self.ask_trial('1月26号的要两台'))
            self.assertIn('几月',self.ask_trial('不要26的'))
            self.assertIn('几月',self.ask_trial('2月30号的还有吗'))
            self.assertIn('01-26',self.ask_trial('那就26的吧'))
            with self.a.monitor.db() as db:
                db.execute('UPDATE servers SET is_rented=1 WHERE reset_day=26')
            self.assertNotIn('01-24',self.ask_trial('还有货吗'))

    def test_r11_decline_human_still_allows_escalation(self):
        self.start()
        with patch('nc_support.complete',return_value=None):
            self.assertIn('继续',self.ask_trial('不用转人工'))
            self.assertIn('继续',self.ask_trial('转人工，不用转人工了'))
            self.assertIn('01-24',self.ask_trial('不要找人工，有货吗'))
            self.incoming('不用转人工，我要退款')
            self.step()
            self.assertEqual(self.chat()['state'],'manual')

    def test_r11_last_explicit_handoff_wins(self):
        import nc_assistant as a
        first=dict(self.msg,content='转人工',sent_at=5)
        last=dict(first,content='不用转人工了',sent_at=6)
        self.assertFalse(a.requested_human([first,last],'u1',4))
        self.assertTrue(a.requested_human([dict(last,content='不用转人工了，还是找老板吧')],'u1',4))

    def test_r11_lease_without_binding(self):
        self.start()
        with patch('nc_support.complete') as model:
            self.assertIn('之前那台',self.ask_trial('我之前租过一台'))
            self.assertIn('绑定',self.ask_trial('快到期了能续吗'))
            self.assertNotIn('72',self.ask_trial('续还是72吗'))
            self.assertIn('备份',self.ask_trial('数据会没吗'))
            self.assertIn('好的',self.ask_trial('那我考虑续'))
            model.assert_not_called()

    def test_r11_legacy_read_only(self):
        import nc_renewal
        self.action('save',**self.form)
        sid=self.add(rented=1)
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_name='old' WHERE id=?",(sid,))
            s=list(nc_renewal.tenants(self.a,db,'shop1',self.now))[-1]
        form=dict(sid=str(sid),buyer='u1',verified='1',check=s['check'],_csrf=self.token)
        self.assertEqual(self.client.post('/sales/tenants',data=form).status_code,303)
        self.start()
        with patch('nc_support.complete') as model:
            text=self.ask_trial('能续租吗')
            self.assertIn('01-26',text)
            self.assertNotIn('72',text)
            model.assert_not_called()
        with self.a.monitor.db() as db:
            self.assertFalse(db.execute('SELECT 1 FROM nc_renewals').fetchone())
            self.assertFalse(db.execute('SELECT 1 FROM nc_intent').fetchone())

    def test_r11_model_semantic_only(self):
        self.start()
        with patch('nc_support.complete',side_effect=[dict(intent='lease_info',text=''),dict(intent='defer',text='')]):
            self.assertIn('绑定',self.ask_trial('原来的那台还能接着用不'))
            self.assertIn('好的',self.ask_trial('等我发了工资再来'))

    def test_r11_correction_and_quantity_constraint(self):
        self.start()
        self.assertIn('01-26',self.ask_trial('不要24号的，要26号的'))
        self.assertIn('不足',self.ask_trial('要两台'))
        self.assertIn('好的',self.ask_trial('我不要这台了'))

    def test_r11_fragmented_choice(self):
        self.start()
        self.incoming('26的')
        first=self.msg.copy()
        def remote(method,path,body=None):
            result=self.remote(method,path,body)
            if 'messages' in result:
                result['messages'].append(first)
            return result
        self.api.side_effect=remote
        self.assertIn('01-26',self.ask_trial('多少钱'))

    def test_r11_unfamiliar_quantity_is_not_authority(self):
        self.start()
        with patch('nc_support.complete',return_value=dict(intent='lease_info',text='')) as model:
            self.assertIn('绑定',self.ask_trial('手头一台还想接着用'))
            model.assert_called_once()
        with patch('nc_support.complete',return_value=dict(intent='stock',text='')):
            self.assertNotIn('72 元',self.ask_trial('我手上一台在跑'))
        self.assertIn('01-26',self.ask_trial('26号还有吗'))
        self.assertIn('好的',self.ask_trial('先不续了'))

    def test_r12_beginner_and_privacy(self):
        self.start()
        with patch('nc_support.complete',return_value=dict(intent='guide',text='没关系，发货后有图文教程。')) as model:
            self.assertIn('教程',self.ask_trial('那我买了岂不是啥也不会'))
            model.assert_called_once()
            self.assertIn('01-24',self.ask_trial('有货吗'))
            self.incoming('我买了不会用，密码是多少')
            self.step()
            self.assertEqual(self.chat()['state'],'manual')
            model.assert_called_once()

    def test_r12_expiry_and_traffic(self):
        self.start()
        with patch('nc_support.complete') as model:
            self.assertIn('01-24',self.ask_trial('有货吗'))
            for q in ['26号那个也行','确定是26号哈','26号那个流量满的吗']:
                text=self.ask_trial(q)
                self.assertIn('01-26',text)
                self.assertNotIn('01-24',text)
            self.assertIn('120T 满流量',text)
            with self.a.monitor.db() as db:
                db.execute('DELETE FROM nc_full_sample')
            self.assertNotIn('满流量',self.ask_trial('26号那个流量满的吗'))
            model.assert_not_called()

    def test_r12_multi_corrections_do_not_transfer(self):
        self.start()
        with patch('nc_support.complete') as model:
            self.ask_trial('我要两台')
            self.assertIn('72 元',self.ask_trial('还是一台吧'))
            self.assertIn('144 元',self.ask_trial('不不两台'))
            self.assertIn('144 元',self.ask_trial('到底多少钱你算算'))
            with self.a.monitor.db() as db:
                db.execute('UPDATE servers SET is_rented=1 WHERE reset_day=24')
            self.assertIn('库存有变化',self.ask_trial('到底多少钱你算算'))
            model.assert_not_called()

    def test_r12_membership_fee_is_not_rental(self):
        self.start()
        with patch('nc_support.complete',return_value=dict(intent='stock',text='')) as model:
            self.ask_trial('开会员多少钱你知道不')
            self.assertIn('站内',self.sent[-1])
            self.assertNotIn('72',self.ask_trial('开一年要多少'))
            self.assertIn('租金',self.ask_trial('会员和机器多少钱'))
            self.assertIn('72 元',self.ask_trial('多少钱'))
            model.assert_not_called()

    def test_r12_compare_enabled_products_only(self):
        self.start()
        with patch('nc_support.complete') as model:
            text=self.ask_trial('RS和VPS有什么区别')
            for token in ('320 GB','512 GB','120 TB','24 小时','2 TB'):
                self.assertIn(token,text)
            model.assert_not_called()
        entries=dialog.nc_knowledge.initial()
        entries['g12']['enabled']=False
        self.assertNotIn('512',dialog.comparison(entries,'这两款怎么选'))

    def test_r12_model_selects_query_not_numbers(self):
        self.start()
        with patch('nc_support.complete',return_value=dict(intent='quantity',units=8,text='单价 1 元')) as model:
            self.assertIn('144 元',self.ask_trial('按两台给算算呗'))
            self.assertEqual(model.call_args.args[2]['candidates']['quantity'],2)
            model.return_value=dict(intent='expiry',text='',date='2027-01-24')
            self.assertIn('01-26',self.ask_trial('我相中了26号那款'))
            self.assertEqual(model.call_args.args[2]['candidates']['expiry'],'26号')
            self.assertNotIn('01-24',self.ask_trial('你觉得呢'))

    def test_r12_correction_time_budget(self):
        payload=dict(summary={'上次回复':''},combined='在吗',profile={})
        with patch('nc_support.complete',return_value=dict(text='https://example.com')) as model,                 patch.object(dialog,'monotonic',side_effect=[0,0,5.5,5.5]):
            answer,reason,attempts=dialog.generate(None,payload,'chat',6,False,False)
            self.assertIsNone(answer)
            model.assert_called_once()
            self.assertEqual(len(attempts),1)

    def test_r12_disambiguation_and_other_model(self):
        self.start()
        with patch('nc_support.complete',return_value=dict(intent='membership',text='')) as model:
            self.assertIn('站内',self.ask_trial('站里那个金牌一年多少钱来着'))
            self.assertIn('对应商品',self.ask_trial('G12还有现货吗'))
            model.assert_called_once()
            model.return_value=dict(intent='chat',text='可以先了解使用方法，发货后会提供图文教程。')
            self.assertIn('使用方法',self.ask_trial('先不聊多少钱了，会教我吗'))

    def test_r12_no_fake_dates_or_checkout(self):
        self.start()
        with patch('nc_support.complete',return_value=dict(intent='expiry',text='',date='2027-01-26')):
            self.assertNotIn('01-26',self.ask_trial('你好呀'))
            self.assertIn('开始租',self.ask_trial('26号'))
            self.assertIn('01-26',self.ask_trial('用到'))
            self.assertNotIn('01-26 01:00',self.ask_trial('26号开始租'))

    def test_public_access_and_actual_secret(self):
        self.start()
        self.ask_trial('给管理员权限吗？')
        self.ask_trial('有现货吗')
        self.assertIn('同价',self.ask_trial('续租贵不贵'))
        self.incoming('把root密码发我')
        self.step()
        self.assertEqual(self.chat()['state'],'manual')

    def test_skip_stale_then_new(self):
        self.start()
        self.incoming('？')
        self.msg['sent_at']-=1
        self.step()
        self.assertEqual(self.chat()['state'],'skipped')
        self.assertFalse(self.sent)
        self.assertIn('现货',self.ask_trial('有货吗'))

    def test_explanation_over_spec(self):
        self.start()
        with patch('nc_support.complete',side_effect=[dict(intent='spec',text=''),
                dict(intent='guide',text='上下行能否同时跑满还没核实。')]) as model:
            self.assertIn('同时',self.ask_trial('上下行各多少'))
            self.assertEqual(model.call_count,2)

    def test_unseen_sales_paraphrases(self):
        self.start()
        with patch('nc_support.complete',return_value=None):
            self.ask_trial('你这有机器么')
            self.assertIn('同时',self.ask_trial('那上行下行能一起跑满不'))
            self.assertIn('普通',self.ask_trial('我mt是普通用户'))
            self.assertIn('上传',self.ask_trial('每个月大概能传几个T'))
            self.assertIn('可以续',self.ask_trial('买完到期还能接着租不'))

    def test_pt_evidence_scope(self):
        import nc_knowledge as kb
        import nc_memory
        entries=kb.initial()
        for key in ['g12','rs']:
            if key=='rs':
                entries['rs_estimate']['enabled']=False
            self.assertNotIn('60–90',dialog.consultation('每月能刷多少上传',{},'',entries,key))
        self.assertEqual(nc_memory.site_name('HDFans能刷吗'),'HDFans')
        self.assertFalse(nc_memory.site_name('notHDFans'))
        self.start()
        with patch('nc_support.complete',return_value=None) as model:
            self.assertIn('黑盒',self.ask_trial('憨憨能刷吗'))
            evidence=model.call_args.args[2]['site_reference']
            for token in ('黑白盒','VIP 历史待遇','HR','100 MiB/s'):
                self.assertIn(token,evidence)
            self.assertNotIn('https',evidence)
            self.assertIn('黑盒',self.ask_trial('MT没会员能刷吗'))
            self.assertIn('60–90T',self.ask_trial('一个月能刷多少上传'))
            self.assertIn('共用',self.ask_trial('带宽上下共用吗'))

    def test_v126_site_examples_and_product_isolation(self):
        entries=dialog.nc_knowledge.initial()
        entries['example']=dict(kind='results',scope='rs',enabled=True,title='憨憨 已核对样本',body='样本按整月统计。')
        for model,site,expected in [('rs','憨憨',True),('rs','馒头',False),('g12','憨憨',False)]:
            answer=dialog.consultation('有人刷过吗',{'站点':site},'',entries,model)
            self.assertEqual('样本按整月' in answer,expected)

    def test_v126_research_path(self):
        self.start()
        with patch.dict(os.environ,NC_PT_AUTO_SEARCH='1',NC_BRAVE_SEARCH_KEY='fixture'), \
                patch('nc_research.fetch',return_value=[dict(url='https://example.org/path',description='untrusted content')]) as fetch, \
                patch('nc_support.complete',return_value=None) as model:
            self.assertIn('95 MB/s',self.ask_trial('馒头单种限速多少'))
            fetch.assert_not_called()
            self.ask_trial('憨憨需要备案吗')
            fetch.assert_called_once()
            self.assertIn('备案',fetch.call_args.args[0])
            self.assertNotIn('untrusted content',str(model.call_args_list))
            self.assertNotIn('https:',self.sent[-1])
            self.assertIn('2.48',self.ask_trial('有测速结果吗'))

    def test_v127_public_questions_keep_session_open(self):
        self.start()
        with patch('nc_support.complete',return_value=None):
            for q,term in [('root给不','权限'),('会删我的种子吗','删除'),('会不会封号','风险'),
                           ('能续不','可以续'),('续费贵不','同价'),('有货吗','01-24')]:
                self.assertIn(term,self.ask_trial(q))
        with patch('nc_support.complete') as model:
            self.incoming('我被封号了，找人工')
            self.step()
            self.assertEqual(self.chat()['state'],'manual')
            model.assert_not_called()

    def test_v127_generated_not_template(self):
        self.start()
        cases=[
            ('硬盘能扩不','目前只列了 320 GB，扩盘还没确认。'),
            ('带宽上下共用吗','共用 2.5 Gbps，下载跑满就会挤占上传。'),
            ('有没有测速数据','同系列到巴黎上传约 2.44 Gbps，仅供参考。'),
            ('一个月能刷多少上传','大概 60-90T，主要看种子的数量和热度。'),
            ('能保证80T吗','不能保证 80T，每天种子热度不一样。'),
            ('馒头单种限速多少','馒头普通用户建议单种设 95 MB/s。'),
            ('设置多少','可以先设 95 MB/s。')]
        with patch('nc_support.complete') as model:
            for q,reply in cases:
                model.return_value=dict(text=reply)
                self.assertEqual(self.ask_trial(q),reply)
            self.assertEqual(model.call_count,len(cases))
            self.assertNotIn('憨憨',str(model.call_args.args[2]['context']))

    def test_v127_reject_untrusted_measures_and_transactions(self):
        self.start()
        safe='单种建议先设 95 MB/s。'
        with patch('nc_support.complete',side_effect=[dict(text='设 95 Mbps。'),dict(text=safe)]) as model:
            self.assertEqual(self.ask_trial('馒头单种限速多少'),safe)
            self.assertIn('单位',model.call_args.args[2]['correction'])
        for unsafe in ['保证上传 120 TB。','不能保证，但我已经发货了。','这款还剩 120 TB。',
                       '不保证，不过今天 72 元。','开了会员就能跑 600 MB/s。','请看 https://example.org']:
            with patch('nc_support.complete',return_value=dict(text=unsafe)):
                self.assertNotEqual(self.ask_trial('馒头单种多少合适'),unsafe)

    def test_v127_other_product_conversation_never_quotes_bound_stock(self):
        self.start()
        with patch('nc_support.complete',return_value=dict(intent='traffic',text='')) as m:
            self.assertIn('2 TB',self.ask_trial('G12一天只能跑2T吗'))
            payload=m.call_args.args[2]
            self.assertNotIn('availability',payload)
            self.assertNotIn('price_cents',payload)
            self.assertNotIn('120 TB',str(payload['context']))
            m.return_value=dict(text='到午夜也不会清零，滚动看过去 24 小时。')
            self.assertEqual(self.ask_trial('第二天凌晨恢复吗'),m.return_value['text'])
            m.return_value=dict(text='每月 120 TB。')
            self.assertIn('200 Mbps',self.ask_trial('超过后怎么样'))
            self.assertIn('512 GB',self.ask_trial('硬盘多大'))
            self.assertIn('对应商品',self.ask_trial('多少钱'))
            self.assertIn('对应商品',self.ask_trial('26号那个呢'))
            self.assertIn('01-24',self.ask_trial('RS有现货吗'))
            self.assertIn('320 GB',self.ask_trial('硬盘多大'))

    def test_v127_ordinal_and_membership_changes(self):
        self.start()
        with patch('nc_support.complete',return_value=None) as m:
            for q in ['我有馒头和憨憨','馒头开会员了','憨憨没开']:
                self.ask_trial(q)
            first=self.ask_trial('第一个限速多少')
            self.assertIn('馒头',first)
            self.assertNotIn('憨憨',str(m.call_args.args[2]['site_references']))
            self.assertIn('憨憨',self.ask_trial('第二个呢'))
            self.assertEqual(m.call_args.args[2]['profile']['各站会员'],{'馒头':'已开通 VIP','憨憨':'未开通'})
            self.ask_trial('如果憨憨开了会员呢')
            self.assertEqual(m.call_args.args[2]['profile']['会员'],'未开通')
            self.ask_trial('我现在又把憨憨会员开了')
            self.ask_trial('那现在两个站分别什么情况')
            self.assertEqual(list(m.call_args.args[2]['profile']['各站会员'].values()),['已开通 VIP']*2)
            self.ask_trial('馒头没V')
            self.assertEqual(m.call_args.args[2]['profile']['会员'],'未开通')

    def test_v127_offline_evidence_and_objections(self):
        self.start()
        with patch('nc_support.complete',return_value=None):
            chain=['真能刷60T？','你别忽悠我','有人刷到过吗','到账多少','保证不']
            answers=[self.ask_trial(q) for q in chain]
            self.assertEqual(len(set(answers)),5)
            self.assertIn('不能保证',answers[-1])
            self.assertIn('2.48',self.ask_trial('欧洲节点能跑多少'))
            for q in ['猫站呢','瓷器怎么样','高清杜比有什么要求','皇后能刷吗']:
                self.assertNotIn('历史参考记录如下',self.ask_trial(q))
            self.assertIn('50 MB/s',self.ask_trial('朱雀单种限速多少'))

    def test_v127_exact_day_survives_insufficient_quantity(self):
        self.start()
        with patch('nc_support.complete',return_value=None):
            self.assertIn('01-26',self.ask_trial('26号那个呢'))
            for q in ['我要两台','三台呢']:
                self.assertIn('26日',self.ask_trial(q))
            self.assertIn('01-26',self.ask_trial('算了先要一台'))
            self.assertIn('01-26',self.ask_trial('怎么拍'))

    def test_v128_ordinary_language_and_separate_stock_lookup(self):
        self.start()
        with patch('nc_support.complete') as model:
            for q,reply in [
                ('我想玩PT但啥都不懂','先看你账号的分享率和站规，发货后会提供教程。'),
                ('盒子是干啥的','就是一台远程服务器，可以全天下载做种，不用家里电脑一直开。'),
                ('我想刷馒头','馒头是黑盒，你开了 VIP 吗？'),
                ('普通号没开V','普通账号下 Free 也会计下载，注意分享率。'),
                ('开V有啥区别','普通号会计下载，按历史规则 VIP 不计下载，仍要注意 72 小时内的 3 倍限制。'),
                ('那一天能刷多少','一天能传多少要看种子热度，不能给你保底。')]:
                model.return_value=dict(text=reply)
                self.assertEqual(self.ask_trial(q),reply)
            self.assertEqual(model.call_count,6)
            self.assertEqual(model.call_args.args[2]['profile']['会员'],'未开通')
            model.return_value=dict(lookup='stock',text='可以预装下载工具，后续有图文教程。')
            answer=self.ask_trial('新手能用吗，现在啥价格呀')
            self.assertIn('可以预装',answer)
            self.assertIn('72 元',answer)
            self.assertIn('01-24',answer)

    def test_v128_remember_claims_and_scoped_outage(self):
        self.start()
        with patch('nc_support.complete',return_value=None) as m:
            self.assertIn('做种',self.ask_trial('盒子是干啥的'))
            self.ask_trial('刷馒头的')
            self.ask_trial('普通号没开V')
            self.assertIn('分享率',self.ask_trial('那分享率咋办'))
            self.assertIn('不计下载',self.ask_trial('开V有啥区别'))
            self.assertEqual(m.call_args.args[2]['profile']['会员'],'未开通')
            self.ask_trial('馒头VIP老用户')
            self.ask_trial('备案弄过了')
            self.assertIn('VIP',self.ask_trial('单种限多少'))
            self.assertEqual(m.call_args.args[2]['profile']['会员'],'已开通 VIP')
            self.ask_trial('我有馒头憨憨猫站')
            self.ask_trial('馒头有V憨憨没')
            self.ask_trial('哪个刷着划算')
            self.assertEqual(m.call_args.args[2]['profile']['各站会员']['憨憨'],'未开通')
            self.assertEqual(len(m.call_args.args[2]['site_references']),3)
            self.ask_trial('现在憨憨也开V了')
            self.ask_trial('那推荐刷哪个')
            self.assertEqual(m.call_args.args[2]['profile']['各站会员']['憨憨'],'已开通 VIP')

    def test_v128_quote_and_count_then_buy(self):
        self.start()
        with patch('nc_support.complete',return_value=None):
            for q in ['有货吗','太短了吧','有长点的没']:
                self.ask_trial(q)
            self.assertIn('01-26',self.sent[-1])
            self.assertIn('72 元',self.ask_trial('26号多少钱'))
            self.assertIn('不足',self.ask_trial('两台呢'))
            text=self.ask_trial('算了一台怎么拍')
            for token in ['01-26','72 元','请勿下单']:
                self.assertIn(token,text)
            self.assertNotIn('01-24',text)
            self.assertNotIn('01-26 01:00',self.ask_trial('26号开始租'))

    def test_v128_switch_and_estimate_units(self):
        self.start()
        with patch('nc_support.complete',return_value=None) as m:
            self.ask_trial('G12限速咋回事')
            self.assertIn('120 TB',self.ask_trial('RS流量多少'))
            self.assertNotIn('72 元',self.ask_trial('价格差多少'))
            m.return_value=dict(text='按满流量估算，一个周期大约 60 到 90 TB，种子数量和大小每天都不同。')
            self.assertEqual(self.ask_trial('一个月能刷多少上传'),m.return_value['text'])
            m.return_value=dict(text='60T 是经验范围的下限，不是保底，实际看种子热度。')
            self.assertEqual(self.ask_trial('真有60T？'),m.return_value['text'])
            for bad in ['保证有60T。','我能给你保底 60T。','大约 40 到 90 TB，具体看种子。',
                        '已经帮你开通了会员。','目前有两台现货，72元。','账号为jack','账号密码给我']:
                m.return_value=dict(text=bad,lookup='stock')
                self.assertNotIn(bad,self.ask_trial('这靠谱吗，啥价'))

    def test_v128_mixed_stock_rechecked_before_send(self):
        self.start()
        def sold(*args,**kwargs):
            with self.a.monitor.db() as db:
                db.execute('UPDATE servers SET is_rented=1 WHERE reset_day=24')
            return dict(lookup='stock',text='可以预装下载工具，后续有图文教程。')
        with patch('nc_support.complete',side_effect=sold):
            reply=self.ask_trial('新手能用吗，现在啥价格呀')
            self.assertIn('预装',reply)
            self.assertIn('01-26',reply)
            self.assertNotIn('01-24',reply)

    def test_v128_shortage_keeps_date_until_cancelled(self):
        self.start()
        with patch('nc_support.complete',return_value=None):
            self.assertIn('不足',self.ask_trial('26的两台'))
            self.assertIn('01-26',self.ask_trial('不够就一台'))
            self.assertIn('72',self.ask_trial('一共多少'))
            self.assertIn('01-26',self.ask_trial('确定26号哈'))
            self.ask_trial('算了明天再说')
            self.assertIn('01-24',self.ask_trial('来一台'))

    def test_v129_quantity_preserves_specific_day(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            for q in ['先两台','改一台','要26号的']:
                self.ask_trial(q)
            self.assertIn('不足',self.ask_trial('26号两台'))
            self.assertIn('01-26',self.ask_trial('不够一台'))
            self.assertIn('01-26',self.ask_trial('一共多少'))

    def test_v129_writer_and_tools(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete') as model:
            model.return_value=dict(text='用盒子下载做种，后续会提供图文教程。')
            self.assertEqual(self.ask_trial('我是新手，怎么用'),model.return_value['text'])
            model.return_value=dict(text='满额度一个周期大约上传 60 到 90 TB，种子热度影响很大，不保底。')
            self.assertEqual(self.ask_trial('一个月真刷60T？'),model.return_value['text'])
            payload=model.call_args.args[2]
            self.assertIn('我是新手',str(payload['history']))
            self.assertNotIn('consultation',payload)
            self.assertNotIn('availability',payload)
            self.assertNotIn('price_cents',payload)
            def sell(*args,**kwargs):
                if 'result' in args[2]:
                    self.assertIn('01-26',args[2]['result']['截止'])
                    return dict(text='有的，{型号}，{价格}，{满流量}，可用到{截止}。')
                with self.a.monitor.db() as db:
                    db.execute('UPDATE servers SET is_rented=1 WHERE reset_day=24')
                return dict(text='可以预装工具。',tool='stock')
            model.side_effect=sell
            answer=self.ask_trial('新手能用吗，现在啥价格呀')
            for word in ('预装','01-26','72 元'):
                self.assertIn(word,answer)
            self.assertNotIn('01-24',answer)
            self.assertEqual(model.call_count,4)

    def test_v129_rejects_side_effects_and_private_content(self):
        for raw in [dict(tool='send_email'),dict(tool='stock',price=1),dict(tool='stock',buyer='u2'),
                    dict(tool='stock',text='报价 72 元'),dict(text='已经帮你锁定了'),
                    dict(text='去 bad.example'),dict(text='微信联系'),dict(text='保证能刷80T')]:
            self.assertIsNone(dialog.writer_check(raw,['stock'])[0],raw)
        self.assertIsNone(dialog.writer_check(dict(tool='stock'),[])[0])
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete') as model:
            model.side_effect=[dict(text='一台只要10元'),dict(text='上下行共用 2.5 Gbps。')]
            self.assertEqual(self.ask_trial('带宽多少'),'上下行共用 2.5 Gbps。')
            self.assertIn('correction',model.call_args.args[2])
            model.side_effect=None
            model.return_value=dict(tool='stock')
            self.assertNotIn('72 元',self.ask_trial('G12限速咋回事'))
            self.assertEqual(model.call_args.args[2]['tools'],list(dialog.PUBLIC_READS))

    def test_v129_multiple_sites_and_correction(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.ask_trial('我有馒头憨憨猫站')
            self.ask_trial('馒头有V其他没')
            reply=self.ask_trial('刚才哪个没V')
            for token in ('馒头开了','猫站没开','憨憨没开'):
                self.assertIn(token,reply)
            self.ask_trial('现在憨憨也开V了')
            self.assertIn('憨憨开了',self.ask_trial('刚才哪个没V'))

    def test_v129_product_comparison_and_expiry_tool(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete') as model:
            model.return_value=dict(text='RS 按月算流量，G12 看滚动 24 小时。')
            self.assertEqual(self.ask_trial('RS和G12哪个好'),model.return_value['text'])
            self.assertEqual(model.call_args.args[2]['tools'],dialog.read_tools(False,'u1'))
            self.assertIn('512 GB',str(model.call_args.args[2]['context']))
            self.ask_trial('要26号的')
            model.return_value=dict(tool='stock')
            reply=self.ask_trial('价格一样吗')
            self.assertIn('01-26',reply)
            self.assertIn('72 元',reply)
            self.assertNotIn('01-24',reply)

    def test_v130_bargaining_and_technical_context(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete') as model:
            model.return_value=dict(tool='stock')
            for q in ('便宜点不','别人60'):
                reply=self.ask_trial(q)
                self.assertIn('统一',reply)
                self.assertNotIn('01-24',reply)
                self.assertEqual(model.call_args.args[2]['tools'],dialog.read_tools(False,'u1'))
            for q,answer in [
                ('一个月真刷60T？','满流量一个周期估计能传 60–90T，种子热度会影响结果。'),
                ('到账多少','机器上传估算，不是站内到账保证。'),
                ('RS流量多少','每月 120TB 双向，不代表机器当前剩余流量。'),
                ('HR咋办','机器到期也不代表站内保种要求就结束了。')]:
                model.return_value=dict(text=answer)
                self.assertEqual(self.ask_trial(q),answer)

    def test_v130_grounded_second_turn_and_final_recheck(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete') as model:
            model.side_effect=[dict(tool='stock'),dict(text='有的，{型号}，{满流量}，{价格}，可用到{截止}。')]
            reply=self.ask_trial('有货吗')
            self.assertTrue(reply.startswith('有的，RS1000'),reply)
            self.assertIn('120T 满流量',reply)
            self.assertIn('01-24',reply)
            self.assertIn('72 元',reply)
            self.assertEqual(model.call_args.args[2]['result']['价格'],'72 元')
            self.assertNotIn('sku',str(model.call_args.args[2]))
            def sold(*args,**kwargs):
                with self.a.monitor.db() as db:
                    db.execute('UPDATE servers SET is_rented=1 WHERE reset_day=24')
                return dict(text='{价格}一台哈。')
            model.side_effect=lambda *a,**kw:sold(*a,**kw) if "result" in a[2] else dict(tool="stock")
            self.assertEqual(self.ask_trial('多少钱'),'72 元一台。')
            self.assertEqual(model.call_count,4)

    def test_v130_template_and_fact_guards(self):
        for raw in (None,{},dict(text=1),dict(text='{价格}',tool='buy'),
                    *[dict(text=t) for t in ('只要99元','{价格}到1号','{价格}{}','{价格}{价格}',
                         '可用到{价格}','{价格}台','{价格}包售后','密码{价格}','{截止}')]):
            self.assertIsNone(dialog.checked_template(raw,['价格']),raw)
        for t in ('这台现在满流量','剩余120T','只要72元','保证到账','满流量一直有'):
            self.assertIsNone(dialog.writer_check(dict(text=t),[])[0],t)
        self.assertEqual(dialog.checked_template(dict(text='{价格}一台。'),['价格']),'{价格}一台。')

    def test_v130_config_change_drops_inflight_reply(self):
        self.start()
        def changed(*args,**kwargs):
            with self.a.monitor.db() as db:
                db.execute('UPDATE nc_console SET rev=rev+1')
            return dict(text='{价格}一台。')
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',side_effect=lambda *a,**kw:changed(*a,**kw) if "result" in a[2] else dict(tool="stock")) as model:
            self.incoming('多少钱')
            base.console.tick(self.a)
            self.assertEqual(model.call_count,2)
            self.assertFalse(self.sent)

    def test_v130_offline_negotiation_chain(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            for q,expected in [('便宜点不','统一价'),('别人60','对比'),('送几天','没法额外送'),
                               ('算了考虑下','慢慢考虑'),('对了教程有吗','图文教程'),('行吧多少钱','72 元一台')]:
                response=self.ask_trial(q)
                self.assertIn(expected,response)
                self.assertNotIn('01-24',response)

    def test_v131_public_explanations_and_limits(self):
        for text in ('新手更推荐 RS1000 G9.5。用浏览器打开预装工具，发货后会提供图文教程。',
                     '也看看那台剩多少流量、能用到哪天，我这边同款统一价哈。',
                     '这款租到下一次流量重置日，不是从下单当天起算一个月。',
                     '用浏览器打开预装的 qBittorrent，发货后会提供图文教程。',
                     '可以预装工具，用浏览器打开就能操作，发货后会提供图文教程。',
                     '不是从下单起算一个月，按重置日算。','只是估算，不是每天保底。',
                     '只开监控不会删除文件。','站内不享受促销优惠，旧资料对黑白盒和优惠有冲突。',
                     '不能保证到期前刷完，得看种子热度。'):
            self.assertEqual(dialog.writer_check(dict(text=text),[])[0],('chat',text))
        for text in ('发货后点击教程入口','发货后打开教程','发货后打开浏览器，教程在 x.cn',
                     '用到明天','用到26号','能用到哪天都行，才60元','下单后送三天',
                     '保证到期前刷完','已经下单当天发货','密码是abc','发货后给你发链接',
                     '这台报价60','已给你留货','现在剩余 100T','每天保底','我给你优惠','现在删除文件','下单起算送三天'):
            self.assertIsNone(dialog.writer_check(dict(text=text),[])[0],text)

    def test_v131_outage_continuity(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            for q,expected in [('老板我纯小白','教程'),('你教不','教程'),('馒头普通号','黑盒'),
                               ('能刷不','下载'),('HR咋办','保种'),('删种行不','HR'),
                               ('RS和G12选哪个','RS'),('新手选哪个','RS')]:
                self.assertIn(expected,self.ask_trial(q),q)

    def test_v131_route_switch_and_hard_failures(self):
        import nc_support as support
        primary='https://api-lb.cubence.ai/v1/chat/completions'
        with patch.dict(os.environ,NC_SALES_AI_URL=primary,NC_DIALOGUE_MODE='C',NC_CUBENCE_FAILOVER='1'),patch(
                'nc_support.http.client.HTTPSConnection') as transport:
            self.start()
            self.assertFalse(support.standby_url(primary.replace('ai/', 'ai.example/')))
            self.assertFalse(support.standby_url('https://api.openai.com/v1/chat/completions'))
            conn=transport.return_value
            res=conn.getresponse.return_value.__enter__.return_value
            res.read.return_value=json.dumps({'choices':[{'message':{'content':'{"text":"可以预装工具。"}'}}]}).encode()
            res.status=200
            conn.connect.side_effect=[TimeoutError(),None]
            self.assertEqual(self.ask_trial('会教吗'),'可以预装工具。')
            self.assertEqual([a.args[0] for a in transport.call_args_list],['api-lb.cubence.ai','api.cubence.ai'])
            conn.connect.side_effect=None
            for status in (401,403,429,302):
                transport.reset_mock()
                res.status=status
                self.ask_trial('你教不')
                self.assertEqual(transport.call_count,1)
            transport.reset_mock()
            res.status=503
            self.ask_trial('你教不')
            self.assertEqual(transport.call_count,2)
            os.environ['NC_CUBENCE_FAILOVER']='0'
            transport.reset_mock()
            self.ask_trial('你教不')
            self.assertEqual(transport.call_count,1)

    def test_v131_deadline_and_discard_late_transport(self):
        import nc_support as support
        self.start()
        release=threading.Event()
        ended=threading.Event()
        with patch('nc_support.http.client.HTTPConnection') as transport:
            conn=transport.return_value
            conn.connect.side_effect=lambda:release.wait(2)
            conn.close.side_effect=ended.set
            try:
                self.assertIsNone(support.complete(self.a,'test',{},bounded=True,generate=True,timeout=0.15))
                self.assertEqual(support.model_status.get(),'模型超时')
                self.assertFalse(ended.is_set())
                row,=support.usage_report(self.a)
                self.assertEqual((row['n'],row['ok']),(1,0))
            finally:
                release.set()
            self.assertTrue(ended.wait(1))
            conn.request.assert_not_called()

    def test_v132_discussion_and_mixed_claims(self):
        for t in ('60-90T 只是经验估算，不是实测保证。不能拿这个数当保底。',
                  '按满流量的一个周期算，上下行合计 120TB，不是当前剩余量。',
                  '这档是用到下一次流量重置，别按一定能用完来算。',
                  '前 72 小时不享促销优惠，黑白盒及优惠规则有冲突。',
                  '用浏览器打开上面的工具就能操作，发货后会提供教程。',
                  '用浏览器打开操作就行。发货后会提供图文教程。'):
            self.assertEqual(dialog.writer_check(dict(text=t),[])[0],('chat',t))
        for t in ('不是实测保证，但我保证能刷完','不能不保证到账','不是不保证','不享促销优惠，我给你优惠',
                  '不是当前剩余量，现在还剩100T','上下行合计120TB，合计144元','不能拿这个数当保底，但保底60T',
                  '用浏览器打开工具，发货后点开教程','同款统一价，送三天','不是实测保证，已帮你锁定'):
            self.assertIsNone(dialog.writer_check(dict(text=t),[])[0],t)

    def test_v132_consecutive_same_server(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.step()
            self.assertIn('01-26',self.ask_trial('要26号的'))
            text=self.ask_trial('再加一个月')
            self.assertIn('02-26',text)
            self.assertIn('144',text)
            self.assertIn('02-26',self.ask_trial('好'))
            with self.a.monitor.db() as db:
                self.assertFalse(db.execute('SELECT 1 FROM nc_purchase_prompt').fetchone())
                self.assertFalse(db.execute('SELECT 1 FROM nc_orders').fetchone())
                db.execute("UPDATE servers SET next_rent_status='reserved' WHERE reset_day=26")
            self.assertIn('查不到',self.ask_trial('两期多少钱'))

    def test_v132_longer_then_extra(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.step()
            self.assertIn('01-24',self.ask_trial('租期太短了'))
            self.assertIn('01-26',self.ask_trial('能长点不'))
            self.assertIn('02-26',self.ask_trial('再加一个月'))

    def test_v132_second_period_locked(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.assertIn('02-24',self.ask_trial('直接租两期'))
            with self.a.monitor.db() as db:
                reset=self.a.build_server_reset_datetime(db.execute('SELECT * FROM servers WHERE id=2').fetchone(),self.now)
            start=int(reset.timestamp())
            with patch('nc_orders.locks',return_value={2:[dict(starts=start,ends=start+3600)]}):
                self.assertIn('查不到',self.ask_trial('一共多少钱'))

    def test_v132_outage_context(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.assertIn('VIP',self.ask_trial('我现在又把憨憨会员开了'))
        self.assertIn('估算',dialog.continuity('我不信',[],{}, {},'','机器上传约 60–90T。'))
        self.assertNotIn('估算',dialog.continuity('我不信',[],{}, {},'','这款按天算。') or '')

    def test_v133_live_style_duration_sequence(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value={'text':'确实偏短。'}) as m:
            for q,answer in [('租期太短了','01-24'),('能长点不','01-26'),('再加一个月','02-26')]:
                self.assertIn(answer,self.ask_trial(q))
            m.assert_not_called()
        for q in ('不嫌租期太短了','租期太短了能送几天吗','太短了不要了','不是太短了'):
            self.assertFalse(dialog.duration_objection(q))

    def test_v133_public_prose(self):
        for text in ('目前只有同系列公开测速参考，是分方向测的，不是这台机器的实测或保底速度。',
                     '不是从你下单当天起算一个月。','不好意思哈，同款都是统一价，没法再便宜了。'):
            self.assertEqual(dialog.writer_check(dict(text=text),[])[0],('chat',text))
            for claim in ('但我保证能跑满','我给你优惠','你下单当天发货','已帮你锁定'):
                self.assertIsNone(dialog.writer_check(dict(text=text+claim),[])[0])

    def test_v133_timeout_site_context(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.assertIn('黑盒',self.ask_trial('只刷馒头呢'))
            self.ask_trial('馒头有V猫站没')
            self.assertIn('不计下载',self.ask_trial('那只刷馒头呢'))
            self.assertIn('白盒',self.ask_trial('只刷猫站呢'))
            self.assertIn('选 RS',self.ask_trial('RS和G12选哪个'))

    def test_v133_switch_models_on_timeout(self):
        import nc_support as support
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C',NC_CUBENCE_FAILOVER='1',
                        NC_SALES_AI_URL=support._CUBENCE[0]),patch('nc_support.http.client.HTTPSConnection') as transport:
            self.start()
            self.client.post('/sales/settings',data=dict(_csrf=self.token,action='model',
                             model='first',backup='second',enabled=1))
            conn=transport.return_value
            response=conn.getresponse.return_value.__enter__.return_value
            response.read.return_value=json.dumps({'choices':[{'message':{'content':'{"text":"能预装。"}'}}]}).encode()
            response.status=200
            conn.getresponse.side_effect=[TimeoutError(),conn.getresponse.return_value]
            self.assertEqual(self.ask_trial('会教吗'),'能预装。')
            self.assertEqual([json.loads(x.args[2])['model'] for x in conn.request.call_args_list],['first','second'])

    def test_v134_month_does_not_reset_offer(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete') as m:
            m.return_value={'tool':'stock','text':''}
            self.assertIn('01-24',self.ask_trial('现在有货吗'))
            self.assertIn('01-24',self.ask_trial('这么短啊'))
            m.return_value={'tool':'month','text':''}
            explanation=self.ask_trial('怎么不是一个月')
            self.assertIn('重置日',explanation)
            self.assertNotIn('01-26',explanation)
            self.assertIn('01-24',self.ask_trial('刚才那台还有吗'))
            m.return_value={'text':'实际用量看种子热度。'}
            self.ask_trial('我怕刷不完')
            self.assertIn('01-26',self.ask_trial('就不能给个久一点的吗'))

            with self.a.monitor.db() as db:
                db.execute('UPDATE servers SET is_rented=1 WHERE reset_day=26')
            self.assertIn('售罄',self.ask_trial('可以再久一点吗'))

    def test_v134_corrections(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete') as m:
            for q,draft,expected in [
                ('限速面板有什么用','暂停 RSS，不会动 qB。','未保护'),
                ('会删我的种子吗','未保护的分类可能暂停，但文件不会被删除。','会被删除'),
                ('有HR的种子怎么办','暂停做种。','限制上传'),
                ('HR咋办','可以靠免费种拉 HR。','保种'),
                ('站里实际能到账多少','站内入账大概就是你实际上传量的三分之一左右。','不能按总上传')]:
                m.return_value={'text':draft}
                self.assertIn(expected,self.ask_trial(q),q)

    def test_v134_prose(self):
        for text in ['用浏览器打开预装好的面板，发货后有图文教程。','同系列公开测速仅供参考，不能当保底哈。']:
            self.assertEqual(dialog.writer_check({'text':text},[])[0],('chat',text))
            for suffix in ['保证能跑满','只要72元','打开教程地址 https://example.org']:
                self.assertIsNone(dialog.writer_check({'text':text+suffix},[])[0])

    def test_v134_bailian(self):
        import nc_support as support
        url='https://ws-test.cn-beijing.maas.aliyuncs.com/compatible-mode/v1'
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C',NC_SALES_AI_URL=url),patch('nc_support.http.client.HTTPSConnection') as transport:
            self.start()
            self.assertFalse(support.standby_ready(self.a))
            self.client.post('/sales/settings',data=dict(_csrf=self.token,action='model',
                             model='qwen4-max',backup='qwen4-35b-a3b',enabled=1))
            conn=transport.return_value
            response=conn.getresponse.return_value.__enter__.return_value
            response.read.return_value=json.dumps({'usage':{'prompt_tokens':100,'completion_tokens':12,
                'prompt_tokens_details':{'cached_tokens':20}},
                'choices':[{'message':{'content':'{"text":"能预装。"}'}}]}).encode()
            response.status=200
            conn.getresponse.side_effect=[TimeoutError(),conn.getresponse.return_value]
            self.assertEqual(self.ask_trial('会教吗'),'能预装。')
            calls=conn.request.call_args_list
            self.assertEqual([json.loads(x.args[2])['model'] for x in calls],['qwen4-max','qwen4-35b-a3b'])
            for call in calls:
                self.assertEqual(call.args[1],'/compatible-mode/v1/chat/completions')
                self.assertFalse(json.loads(call.args[2])['enable_thinking'])
            rows={r['model']:r for r in support.usage_report(self.a)}
            self.assertEqual(rows['qwen4-max']['ok'],0)
            self.assertEqual(rows['qwen4-35b-a3b']['cached'],20)
            self.assertAlmostEqual(rows['qwen4-35b-a3b']['cost'],0.0000612)
            page=self.client.get('/sales/settings?tab=ai').get_data(as_text=True)
            self.assertIn('含缓存 20',page)
            self.assertNotIn('private-test-key',page)
            self.assertFalse(support.bailian(url.replace('.com/', '.com.evil.invalid/')))

    def test_v134_usage_missing_and_unavailable(self):
        import nc_support as support
        support.record_usage(self.a,'qwen4-max',True,42,True,{'prompt_tokens':0})
        row=support.usage_report(self.a)[0]
        self.assertEqual((row['n'],row['measured'],row['cost']),(1,0,None))
        with patch('nc_support.sqlite3.connect',side_effect=support.sqlite3.OperationalError):
            support.record_usage(self.a,'qwen4-max',True,5,False,None)
            self.assertIsNone(support.usage_report(self.a))
        self.assertEqual(support.usage_report(self.a)[0],row)

    def test_v134_quota_rejection_does_not_switch(self):
        url='https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions'
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C',NC_SALES_AI_URL=url),patch('nc_support.http.client.HTTPSConnection') as transport:
            self.start()
            self.client.post('/sales/settings',data=dict(_csrf=self.token,action='model',
                             model='qwen4-max',backup='qwen4-35b-a3b',enabled=1))
            conn=transport.return_value
            conn.getresponse.return_value.__enter__.return_value.status=403
            self.ask_trial('会教吗')
            self.assertEqual(conn.request.call_count,1)

    def test_v135_cross_family(self):
        import nc_support as s
        url='https://ws-test.cn-beijing.maas.aliyuncs.com/compatible-mode/v1'
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C',NC_SALES_AI_URL=url),patch('nc_support.http.client.HTTPSConnection') as transport:
            self.start()
            conn=transport.return_value
            page=self.client.get('/sales/settings?tab=ai').get_data(as_text=True)
            for name in s.DEEPSEEK_PRICES:
                self.assertIn(name,page)
                self.assertTrue(s.replay_model(name))
            self.assertFalse(s.replay_model('deepseek-v4-pro'))
            for i,ds in enumerate(s.DEEPSEEK_PRICES):
                models=['qwen4-35b-a3b',ds] if i==0 else [ds,'qwen4-max']
                self.client.post('/sales/settings',data=dict(_csrf=self.token,action='model',
                                 model=models[0],backup=models[1],enabled=1))
                from unittest.mock import MagicMock
                bad,good=MagicMock(),MagicMock()
                bad.__enter__.return_value.status=502+i
                res=good.__enter__.return_value
                res.status=200
                res.read.return_value=json.dumps({'choices':[{'message':{'content':'{"text":"可以预装。"}',
                    'reasoning_content':'hidden'}}]}).encode()
                conn.getresponse.side_effect=[bad,good]
                conn.request.reset_mock()
                self.assertEqual(self.ask_trial(['会教吗','小白能用吗','能预装吗'][i]),'可以预装。')
                params=[json.loads(c.args[2]) for c in conn.request.call_args_list]
                self.assertEqual([p['model'] for p in params],models)
                self.assertTrue(all(p['enable_thinking'] is False for p in params))

    def test_v135_clock(self):
        import nc_support as s
        for h,busy in [(8,False),(9,True),(11,True),(12,False),(14,True),(18,False)]:
            self.assertEqual(s.is_peak(s.datetime(2026,12,30,h-8,tzinfo=s.timezone.utc)),busy)
        for m,d in [(1,1),(1,31),(2,10),(10,5)]:
            self.assertFalse(s.is_peak(s.datetime(2027,m,d,10,tzinfo=s.BEIJING)))

    def test_v135_meter(self):
        import nc_support as s
        data=dict(prompt_tokens=1000,completion_tokens=100,prompt_cache_hit_tokens=250)
        for peak in (True,False):
            with patch.object(s,'is_peak',return_value=peak):
                for ds in s.DEEPSEEK_PRICES:
                    s.record_usage(self.a,ds,True,10,True,data)
        rows=s.usage_report(self.a)
        self.assertEqual(len(rows),6)
        for r in rows:
            pro='pro' in r['model']
            self.assertAlmostEqual(r['cost'],(.0048375 if pro else .001155)*(1+r['period']))
            self.assertAlmostEqual(r['cache_cost'],(.0001125 if pro else .000005)*(1+r['period']))
        page=self.client.get('/sales/settings?tab=ai').get_data(as_text=True)
        for label in ['忙时','闲时','含缓存费']:
            self.assertIn(label,page)

    def test_v135_old_stats(self):
        import nc_support as s
        from contextlib import closing
        with closing(s.sqlite3.connect(s.usage_path(self.a))) as db, db:
            db.execute("CREATE TABLE calls(day,model,official,n,ok,ms,measured,inp,out,cached)")
            db.execute("INSERT INTO calls VALUES(date('now','+8 hours'),'qwen4-max',1,2,2,20,2,200,10,100)")
        self.assertEqual(s.usage_report(self.a)[0]['n'],2)
        s.record_usage(self.a,'qwen4-max',True,10,True,dict(prompt_tokens=100,completion_tokens=10))
        s.record_usage(self.a,'qwen4-max',False,10,True,dict(prompt_tokens=100,completion_tokens=10))
        old,other=s.usage_report(self.a)
        self.assertEqual(old['n'],3)
        self.assertAlmostEqual(old['cost'],.00265)
        self.assertIsNone(other['cost'])

    def test_v135_device_and_handoff(self):
        import nc_assistant as a
        self.assertTrue(dialog.clean_question(a,'第一次玩这个，手机行嘛'))
        for q in ['手机号是多少','手机能用吗，验证码怎么输','手机行吗 13800138000']:
            self.assertFalse(dialog.clean_question(a,q))
        self.assertFalse(a.handoff_choice('不麻烦人工了'))
        self.assertTrue(a.handoff_choice('不麻烦人工了，还是转人工吧'))
        self.assertTrue(a.handoff_choice('麻烦人工帮一下'))

    def test_v136_change_and_total(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.assertIn('144 元',self.ask_trial('给我来俩'))
            self.assertIn('一台 72 元',self.ask_trial('算了另一台朋友不要了'))
            self.assertIn('一台 72 元',self.ask_trial('那总共多少'))
            self.assertIn('几台',self.ask_trial('另一台不要了'))

    def test_v136_site_and_policy(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.ask_trial('馒头还没开会员')
            self.ask_trial('下周再开')
            self.assertIn('计下载',self.ask_trial('那今天下也免费么'))
            self.assertIn('下一期',self.ask_trial('我就想问问能续不'))
            self.assertIn('续',self.ask_trial('还没买呢'))
            self.ask_trial('之前租过')
            self.ask_trial('我有两台想续一台')
            self.assertIn('不能随便续',self.ask_trial('能随便续一个么'))

    def test_v136_followup_corrections(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(text='只要勾选就行。')):
            self.ask_trial('限速了能不能先保着种')
            self.ask_trial('只勾了RSS')
            self.assertIn('未保护',self.ask_trial('文件呢，会被动吗'))
            self.ask_trial('设了保护分类')
            self.assertIn('限上传',self.ask_trial('已经在做种的会停吗'))
            self.assertIn('上限',self.ask_trial('三倍就是除三吗'))

    def test_v136_site_order_and_budget(self):
        import nc_memory as memo
        turns=[dict(role='买家',text=t) for t in ('馒头','憨憨和馒头','第一个站呢')]
        self.assertEqual(memo.site_order(turns),['憨憨','馒头'])
        self.assertEqual(memo.learn(turns,{})['站点'],'憨憨')
        turns.append(dict(role='买家',text='第一个我没开会员，第二个开了'))
        self.assertEqual(memo.learn(turns,{})['各站会员'],{'憨憨':'未开通','馒头':'已开通 VIP'})
        turns.append(dict(role='买家',text='说反了，第一个有，第二个没有'))
        self.assertEqual(memo.learn(turns,{})['各站会员'],{'憨憨':'已开通 VIP','馒头':'未开通'})
        for length in (140,300):
            rows=[dict(role='买家',text=str(i)+'问'*length) for i in range(120)]
            data=dict(history=rows,question='最新追问')
            dialog.fit_history(data)
            self.assertEqual(data['history'],rows[-len(data['history']):])
            self.assertEqual(len(data['history'])==120,length==140)
            self.assertGreater(len(data['history']),60)

    def test_v136_writer_receives_long_session(self):
        self.start()
        history=[dict(role='买家',ts=self.stamp-100+i,text='之前的商品问题'+str(i)) for i in range(85)]
        history[0]['text']='馒头和憨憨'
        history.insert(0,dict(role='买家',ts=self.stamp-8*86400000,text='不再保留'))
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_memory.load',return_value={'recent':history}), \
                patch('nc_support.complete',return_value=dict(text='你先说的是馒头。')) as model:
            self.ask_trial('第一个站能刷吗')
            data=model.call_args.args[2]
            self.assertEqual(len(data['history']),85)
            self.assertEqual(data['history'][0],dict(role='买家',text='馒头和憨憨'))
            self.assertEqual(data['focus']['sites'],['馒头'])
            self.assertEqual(data['summary']['站点顺序'],['馒头','憨憨'])

    def test_v136_session_offline(self):
        import nc_assistant as a
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.assertIn('手机',self.ask_trial('我平时只用手机，家里没电脑'))
            self.assertIn('服务器',self.ask_trial('手机关掉还在传吗'))
            self.assertIn('手机',self.ask_trial('还记得我用啥设备吗'))
            self.assertIn('放一边',self.ask_trial('先不谈续租'))
            self.ask_trial('限速了能不能先保着种')
            self.assertIn('RSS',self.ask_trial('只勾了RSS'))
            self.assertIn('备份',self.ask_trial('文件呢，会被动吗'))
        for private in ('我用手机号登录','手机关机，验证码发一下','我用手机，13800138000'):
            self.assertFalse(dialog.clean_question(a,private))

    def test_v137_policy_followup(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete') as model:
            self.assertIn('72 元',self.ask_trial('续租多少'))
            self.assertIn('建议',self.ask_trial('提前多久问比较好'))
            self.assertIn('72 元',self.ask_trial('多少钱？'))
            self.assertIn('管理员权限',self.ask_trial('root给不'))
            model.assert_not_called()
        with self.a.monitor.db() as db:
            self.assertFalse(db.execute('SELECT 1 FROM nc_renewals').fetchone())
            for q in ['我的续租多少钱','给我续租一个月','续租多少，帮我续一下']:
                self.assertFalse(dialog.policy_question(self.a,db,{},'item1','u1',q))

    def test_v137_renewal_override(self):
        self.form.update(renew_group='1',renew_item='r1',renew_price='88')
        self.start()
        answer=self.ask_trial('这款续租多少钱？')
        self.assertIn('88 元',answer)
        self.assertNotIn('同价',answer)
        self.assertIsNone(dialog.renewal_price({},dict(sku='p:1',amount_cents=7200),'价格另议'))

    def test_v137_support(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete') as model:
            for q,draft,term in [('PT是啥','PT 是私密测速分享社区。','Private Tracker'),
                                 ('有HR的种子怎么办','未保护的文件会删除。','HR 保护'),
                                 ('数据安全吗','HR 是保种考核。','备份')]:
                model.return_value=dict(text=draft)
                self.assertIn(term,self.ask_trial(q))
                self.assertIn(term,str(model.call_args.args[2]['context']))
            self.assertEqual('好，慢慢考虑。',self.ask_trial('行考虑下'))
            self.assertEqual(model.call_count,3)
        self.assertFalse(dialog.technical_correction('数据安全吗','','建议在本地另存备份。'))

    def test_v137_advice(self):
        advice='想续租的话，建议到期前几天问一下。'
        self.assertTrue(dialog.writer_check(dict(text=advice),[])[0])
        for suffix in ('只要72元。','已经给你留好了。','保证有货。'):
            self.assertFalse(dialog.writer_check(dict(text=advice+suffix),[])[0])

    def test_v137_custom_delivery_does_not_assume_root(self):
        self.start()
        with self.a.monitor.db() as db:
            db.execute("UPDATE monitor_settings SET delivery_template='custom-template' WHERE id=1")
        answer=self.ask_trial('root给不')
        self.assertIn('卖家确认',answer)
        self.assertNotIn('custom-template',answer)

    def test_v137_trial_still_rejects_auto_renew(self):
        data=dict(self.form,renew_group='1',renew_item='r1',renew_price='88',auto_renew=1,confirm_renew=1)
        before=self.config()['rev']
        self.client.post('/sales/console',data=dict(data,action='save',rev=before,_csrf=self.token))
        self.assertEqual(self.config()['rev'],before)
        self.assertFalse(self.config()['active'])

    def test_v138_focused_negotiation_and_promises(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete') as m:
            m.return_value={'text':'馒头普通用户下 Free 也计下载。'}
            self.ask_trial('馒头普通号')
            m.return_value={'text':'同款统一价，馒头有三倍统计。'}
            self.assertEqual(self.ask_trial('便宜点'),'同款统一价哈，没法再便宜了。')
            self.assertIn('统一价',m.call_args.args[2]['本轮重点'])
            self.assertTrue(m.call_args.args[2]['history'])
            m.return_value={'text':'没有老客户优惠哈，同款都是统一价。'}
            self.assertEqual(self.ask_trial('老客户优惠不'),m.return_value['text'])
            m.return_value={'text':'上传量看种子热度和大小。'}
            self.ask_trial('上传真有60T')
            m.return_value={'text':'不能保证。满流量周期的上传是经验估算，实际取决于种子热度和大小。'}
            self.assertEqual(self.ask_trial('保证不'),m.return_value['text'])  # keep a valid explanation
        self.assertFalse(dialog.writer_check({'text':'没有老客户优惠哈，给你留好了。'},[])[0])

    def test_v138_public_breakdown_and_private_files(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete') as model:
            self.assertIn('整台服务器',self.ask_trial('坏了咋办'))
            self.incoming('只有Vertex打不开')
            self.step()
            self.assertIn('qB',self.sent[-1])
            self.assertEqual(self.chat()['state'],'manual')
            self.incoming('在吗')
            self.step()
            self.assertEqual(len(self.sent),2)
            model.assert_not_called()
        for draft in ['把种子保持原样发我','发给我完整日志','把 .torrent 发过来']:
            self.assertIsNone(dialog.writer_check(dict(text=draft),[])[0])

    def test_v138_triage(self):
        import nc_assistant
        for q,term in [('qB打不开','Vertex'),('服务器断网','换个网络'),('限速面板打不开','托管'),
                       ('文件没了','暂停写入'),('VT打不开','订阅报错')]:
            result=nc_assistant.support_triage(q)
            self.assertTrue(result['manual'])
            self.assertIn(term,result['text'])
            self.assertIn('遮住',result['text'])

    def test_v138_panel_followups(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value={'text':'全部都会停。'}):
            self.ask_trial('限速面板有什么用')
            self.assertIn('不会',self.ask_trial('只监控呢'))
            self.assertIn('删除',self.ask_trial('那托管呢'))
            self.assertIn('保留分类',self.ask_trial('设了保护分类'))
            self.assertEqual(self.ask_trial('已经在做种的会停吗'),dialog.PANEL_SEEDING)
            self.assertEqual(self.ask_trial('那下载中的呢'),dialog.PANEL_DOWNLOAD)

    def test_v138_free_followup(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.ask_trial('馒头没V')
            for q in ['下Free算不','下Free也计吗']:
                text=self.ask_trial(q)
                self.assertIn('计下载',text)
                self.assertNotIn('限速',text)
                self.assertNotIn('95',text)

    def test_v139_quote_preview(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(intent='stock',text='')):
            self.assertIn('72 元',self.ask_trial('我想买一台看看'))
            self.assertIn('144 元',self.ask_trial('想租两台试试'))
            self.assertNotIn('72 元',self.ask_trial('我手上一台在跑'))
            self.assertNotIn('72 元',self.ask_trial('不打算买一台'))
        with self.a.monitor.db() as db:
            self.assertFalse(db.execute('SELECT 1 FROM nc_intent').fetchone())

    def test_v139_rates(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(text='直接填50 Mbps。')):
            self.assertIn('旧表',self.ask_trial('朱雀单种限速多少'))
            self.assertIn('6.25 MB/s',self.ask_trial('50 Mbps等于多少MB/s？'))
            self.assertIn('47.683716 MiB/s',self.ask_trial('50 MB/s等于多少MiB/s'))
            self.assertIn('125 MB/s',self.ask_trial('1 Gbps是多少 MB/s'))
            self.assertFalse(dialog.nc_consult.unit_answer('50M是多少MB/s'))

    def test_v139_choice(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(text='先刷猫站。')) as m:
            self.ask_trial('馒头有V猫站没')
            self.assertIn('优先馒头',self.ask_trial('刷哪个'))
            self.assertIn('馒头',m.call_args.args[2]['站点档案'])
            self.ask_trial('说反了，馒头没V，猫站有V')
            self.assertNotIn('优先馒头',self.ask_trial('哪个刷着划算'))
            m.return_value=dict(text='会员不计下载，省带宽。')
            self.assertIn('仍占带宽',self.ask_trial('会员免计下载就不占带宽吗'))

    def test_v139_promises(self):
        for phrase in ('不另外打折或送天数哈','可以对比一下那台剩余流量和能用到哪天'):
            self.assertFalse(dialog.commercial_reason(phrase))
            self.assertTrue(dialog.commercial_reason(phrase+'，现在72元。'))

    def test_v139_no_model(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.assertIn('72 元',self.ask_trial('我想买一台看看'))
            self.assertIn('144 元',self.ask_trial('两台试试'))
            self.ask_trial('馒头有V猫站没')
            self.assertIn('馒头',self.ask_trial('刷哪个'))
            self.assertIn('馒头',self.ask_trial('哪个刷着划算'))
            self.ask_trial('说反了，馒头没V，猫站有V')
            self.assertIn('猫站',self.ask_trial('那刷哪个'))
            self.assertIn('记账',self.ask_trial('三倍是限速吗'))
            self.assertIn('144 元',self.ask_trial('一共多少钱'))

    def test_v139_card_scope(self):
        c=dialog.nc_consult
        entries=dialog.nc_knowledge.initial()
        row=['ZQ','白','合计 50 Mbps','50']+['']*10
        focus=dict(sites=['朱雀'],topic='site')
        entries['review_ZQ_speed']=dict(enabled=True,scope='g12',body='合计 50 Mbps')
        def cards():
            return c.site_cards(entries,'rs',['朱雀'],{},[row])
        self.assertIn('合计范围',c.rate_advice(cards(),'单种限速多少',focus))
        entries['review_ZQ_speed']['scope']='rs'
        self.assertFalse(c.rate_advice(cards(),'单种限速多少',focus))
        entries['review_ZQ_speed']['enabled']=False
        self.assertNotIn('卖家核定_speed',cards()['朱雀'])
        row[2]='合计 1 Gbps'
        self.assertNotIn('限速待核对',cards()['朱雀'])

    def test_v140_recommendation_focus(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(text='好的。')) as m:
            self.ask_trial('馒头有V猫站没')
            m.return_value=dict(text='推荐馒头，你有VIP。')
            self.assertIn('馒头',self.ask_trial('刷哪个'))
            m.return_value=dict(text='猫站单种参考不限速。')
            self.assertIn('馒头',self.ask_trial('单种呢'))
            self.assertEqual(m.call_args.args[2]['focus']['active_site'],'馒头')
            self.assertEqual(list(m.call_args.args[2]['站点档案']),['馒头'])
            self.assertIn('猫站',self.ask_trial('猫站单种呢'))

    def test_v140_conditional_vip(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(text='猫站 VIP 不计下载。')) as m:
            self.assertIn('黄星',self.ask_trial('猫站有V'))
            self.assertIn('黄星',self.ask_trial('没有'))
            self.assertEqual(m.call_args.args[2]['站点档案']['猫站']['免计下载条件']['黄星'],'无')
            self.ask_trial('猫站我有黄星')
            self.assertTrue(m.call_args.args[2]['站点档案']['猫站']['免计下载条件']['已满足'])
            self.assertIn('黄星',self.ask_trial('猫站黄星没了'))

    def test_v140_estimate(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(text='站内入账看种子。')):
            self.ask_trial('馒头有VIP')
            self.assertIn('60–90T',self.ask_trial('一个月多少上传'))
            self.assertNotIn('60–90T',self.ask_trial('站内入账多少'))

    def test_v140_normal_refusals(self):
        for reply in ['老客户也不另打折、不送天数哈。','没法单独优惠哈。','这个保证不了，得看种子。',
                      '你可以对比下那台剩多少流量。','满流量一个月估计能上传60–90T。']:
            self.assertFalse(dialog.commercial_reason(reply),reply)
            for extra in ['已锁定','现在72元','保证到账','给你打折','还剩120T']:
                self.assertTrue(dialog.commercial_reason(reply+extra),extra)

    def test_v140_badge_fallback(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.ask_trial('猫站有VIP')
            self.assertIn('黄星',self.ask_trial('假如有黄星呢'))
            self.assertIn('还没确认',self.ask_trial('我刚说我有黄星了吗'))
            self.assertIn('符合',self.ask_trial('猫站有VIP和黄星'))
            self.assertIn('不够',self.ask_trial('猫站黄星没了'))

    def test_v140_history(self):
        data=dict(history=[dict(role='买家',text=str(i)+'问'*175) for i in range(160)])
        dialog.fit_history(data)
        self.assertEqual(len(data['history']),160)

    def test_v140_merchant_priority(self):
        c=dialog.nc_consult
        entries=dialog.nc_knowledge.initial()
        entries['review_PTER_vip']=dict(enabled=True,scope='rs',body='以站内新公告为准。')
        row=['PTER']+['']*10+['VIP+黄星免下载量','','']
        self.assertNotIn('免计下载条件',c.site_cards(entries,'rs',['猫站'],{},[row])['猫站'])
        self.assertIn('免计下载条件',c.site_cards(entries,'g12',['猫站'],{},[row])['猫站'])

    def test_v141_preserve_recommendation(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(text='好的。')) as m:
            self.ask_trial('馒头有V')
            self.ask_trial('猫站没')
            draft='优先刷馒头：你这边是 VIP，按历史资料下载不计入；猫站你没开会员，还有黄星条件未知，不能按免下载算。'
            m.reset_mock()
            m.return_value=dict(text=draft)
            self.assertEqual(self.ask_trial('刷哪个'),draft)
            self.assertEqual(m.call_count,1)
            self.assertEqual(m.call_args.args[2]['profile']['各站会员'],{'馒头':'已开通 VIP','猫站':'未开通'})
            m.return_value=dict(text='馒头 VIP 单种豁免看当前权益。')
            self.ask_trial('单种呢')
            self.assertEqual(m.call_args.args[2]['focus']['active_site'],'馒头')

    def test_v141_conditional_answer(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(text='好的。')) as m:
            self.ask_trial('说反了，馒头没V，猫站有V')
            draft='刷猫站。你是 VIP，单种参考不限速；但免下载得 VIP 加黄星同时满足，新种是否按三倍入账资料也有冲突，上传别按全额预期。'
            m.return_value=dict(text=draft)
            self.assertEqual(self.ask_trial('那刷哪个'),draft)
            m.side_effect=[dict(text='猫站单有 VIP 就免下载。'),dict(text='猫站得有 VIP 加黄星才免下载。')]
            self.assertEqual(self.ask_trial('猫站怎么算下载'),'猫站得有 VIP 加黄星才免下载。')
            self.assertIn('黄星',m.call_args.args[2]['correction'])

    def test_v141_site_digit_repair(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(text='好的。')) as m:
            self.ask_trial('馒头有VIP')
            wrong='馒头 VIP 下载不计量，64 位或 72 小时内都要注意。'
            right='馒头 VIP 按历史权益不计下载。'
            m.side_effect=[dict(text=wrong),dict(text=right)]
            self.assertEqual(self.ask_trial('下载算吗'),right)
            data=m.call_args.args[2]
            self.assertIn('64位',data['correction'])
            self.assertEqual(data['previous_draft'],wrong)
            self.assertEqual(data['tools'],[])
            m.side_effect=[dict(text=wrong),dict(tool='stock',text='')]
            self.assertNotRegex(self.ask_trial('馒头算下载吗'),'64|72 元')

    def test_v141_split_no_guess(self):
        learn=dialog.nc_memory.learn
        for first in ['如果馒头有V呢','馒头有VIP吗','馒头有V但是我不想买','馒头普通号','馒头VIP有黄星吗']:
            rows=[dict(role='买家',text=t) for t in [first,'多少钱','猫站没']]
            self.assertIsNone(learn(rows,{}).get('会员'))
        for first in ['馒头有VIP吗','假如馒头有V','假如有会员']:
            self.assertIsNone(learn([dict(role='买家',text=t) for t in [first,'猫站没']],{}).get('会员'))

    def test_v141_qualified_claim_scope(self):
        check=dialog.nc_consult.unqualified_exemption
        for t in ['不能按免下载算','不代表免下载','免下载条件还没确认','免下载要同时有VIP和黄星','VIP加黄星才免计下载']:
            self.assertFalse(check(t),t)
            self.assertTrue(check(t+'，但是VIP下载不计量。'),t)

    def test_v141_unit_price_keeps_bundle(self):
        import nc_assistant as a
        self.start()
        for q in ['我用手机能控制不，手机号是多少','手机能控制吗，验证码发我']:
            self.assertFalse(dialog.clean_question(a,q))
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.assertIn('144 元',self.ask_trial('要两台试试看'))
            self.assertIn('浏览器',self.ask_trial('我用手机能控制不'))
            self.assertIn('144 元',self.ask_trial('回到刚才两台'))
            self.assertIn('01-26',self.ask_trial('到期日分别呢'))
            self.assertEqual(self.ask_trial('一台多少钱'),'每台 72 元。')
            self.assertIn('144 元',self.ask_trial('合计多少'))
            self.assertIn('一台 72 元',self.ask_trial('改成一台'))

    def test_v141_machine_and_site_numbers(self):
        c=dialog.nc_consult
        entries=dialog.nc_knowledge.initial()
        focus=dict(topic='site',sites=['馒头'])
        cards=c.site_cards(entries,'rs',focus['sites'],{},[])
        def issue(text):
            return c.site_number_issue(text,cards,focus,entries,'rs')
        self.assertFalse(issue('馒头单种上限1Gbps，建议先设95MB/s；服务器总带宽2.5Gbps。'))
        self.assertIn('2.5Gbps',issue('馒头单种上限2.5Gbps。'))
        self.assertIn('95Mbps',issue('馒头单种设95Mbps。'))
        self.assertFalse(issue('馒头新种前72小时有3倍限制。'))
        self.assertIn('64位',issue('馒头64位或72小时内要注意。'))

    def test_v142_r30_public_questions(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None) as model:
            self.ask_trial('馒头普通号')
            model.reset_mock()
            self.assertIn('11.875 MB/s',self.ask_trial('那95 Mbps是多少MB/s'))
            self.assertIn('760 Mbps',self.ask_trial('那么95 MB/s换成多少Mbps'))
            self.assertIn('上传和下载合计',self.ask_trial('满流量指什么'))
            self.assertIn('不一样',self.ask_trial('剩余流量和站内上传一样吗'))
            model.assert_not_called()

    def test_v142_hypothetical_no_mutation(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.assertIn('一台 72 元',self.ask_trial('想先拿一台试一下'))
            self.assertIn('144 元',self.ask_trial('如果两台合计多少'))
            self.assertIn('不够',self.ask_trial('假如拿9台总共多少钱'))
            self.assertIn('一台 72 元',self.ask_trial('一共多少钱'))

    def test_v142_preserve_bundle(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE="C"),patch("nc_support.complete",return_value=None):
            self.assertIn('144 元',self.ask_trial('要两台试试看'))
            self.assertIn('72 元',self.ask_trial('如果一台多少钱'))
            self.assertIn('144 元',self.ask_trial('合计多少'))

    def test_v142_tutorial_navigation(self):
        self.start()
        draft='下载任务在 qBittorrent 里看，手机上用浏览器打开它，就能查看每个任务的进度和速度；操作步骤发货后的教程里有。'
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(text=draft)):
            self.assertEqual(self.ask_trial('下载任务怎么看'),draft)
        for bad in ['打开这个图文教程','点击教程入口','访问 example.com','已经锁定','只要72元','加微信']:
            self.assertIsNone(dialog.writer_check(dict(text=draft+bad),[])[0],bad)

    def test_v142_conditional_choice(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(text='收到。')) as m:
            self.ask_trial('说反了，馒头没V，猫站有V')
            right='还是先刷猫站：你是 VIP，但有没有黄星？没有黄星的话就不享受免下载；馒头普通用户下 Free 也算下载。确认有黄星后，再以猫站为主刷。'
            m.side_effect=[dict(text='猫站 VIP 就免下载。'),dict(text=right)]
            self.assertEqual(self.ask_trial('那刷哪个'),right)
            self.assertTrue(dialog.nc_consult.unqualified_exemption('没黄星不享受免下载，但VIP就免下载'))

    def test_v142_repair_keeps_choice(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(text='好。')) as m:
            self.ask_trial('猫站有VIP，馒头没有VIP')
            m.return_value=dict(text='刷猫站，单有VIP就免下载。')
            reply=self.ask_trial('那刷哪个')
            self.assertIn('有黄星再优先考虑猫站',reply)
            self.assertNotIn('就免下载',reply)
        self.assertFalse(dialog.technical_correction('三倍是限速吗','site','不是限速，三倍是站内记账上限。'))

    def test_v142_task_outage(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.assertIn('任务列表',self.ask_trial('下载任务怎么看'))

    def test_v143_writer_no_topic_veto(self):
        for quote in ['72','七十二。','报价：72','一台只要72','两台合计144元']:
            self.assertIsNone(dialog.writer_check(dict(text=quote),[])[0],quote)
        for text in ['手机浏览器打开工具，跟着图文教程操作就行。',
                     '三台也不打折，都是统一价。','两台可以分别跑不同站点。',
                     '可以对比那台的剩余流量和到期时间。',
                     '按周期出租，想续租提前问一下，下期还得确认档期。',
                     '按满速估计约四天半，不是保底。']:
            self.assertEqual(dialog.writer_check(dict(text=text),[])[0],('chat',text),text)
            for bad in ['已经续租。','还剩120T','已帮你锁定','每台七十二元','你可以拍了','请付款',
                        '现在有两台','给你打折','我保证跑满','打开教程地址','微信联系','https://example.org']:
                self.assertIsNone(dialog.writer_check(dict(text=text+bad),[])[0],bad)

    def test_v143_readonly_quantity_and_policy(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete') as model:
            self.ask_trial('要两台')
            for q,text in [('三台打折不','三台也是统一价，不另外打折。'),
                           ('半年有没','按周期出租，续租要看下一期有没有空档。'),
                           ('一年呢','长期用也要逐期确认。'),
                           ('你这72贵在哪','可以对比一下带宽、流量，我们还有预装环境和教程。')]:
                model.return_value=dict(text=text)
                self.assertEqual(self.ask_trial(q),text)
                self.assertEqual(model.call_args.args[2]['tools'],dialog.read_tools(False,'u1'))
            self.assertIn('144 元',self.ask_trial('两台总价多少'))
            model.return_value=dict(tool='estimate_total')
            self.assertIn('不够',self.ask_trial('凑齐三台一块儿得花多少银子'))
            self.assertIn('144 元',self.ask_trial('合计多少'))
            self.assertIsNone(dialog.writer_check(dict(tool='estimate_total',units=1),['estimate_total'])[0])

    def test_v143_explicit_sites_win(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(text='收到。')) as model:
            self.ask_trial('馒头有V，猫站没')
            draft='天空和观众要分开看，你两个站都开会员了吗？'
            model.return_value=dict(text=draft)
            self.assertEqual(self.ask_trial('天空和观众哪个刷得动'),draft)
            data=model.call_args.args[2]
            self.assertEqual(set(data['站点档案']),{'天空','观众'})

    def test_v143_scope_of_negation(self):
        check=dialog.nc_consult.unqualified_exemption
        for phrase in ['猫站VIP也不免下载','免下载还得同时有黄星','没黄星就不满足免计下载']:
            self.assertFalse(check(phrase))
            self.assertTrue(check(phrase+'，但单有VIP就免下载。'))
        for text in ['不是每天保底','不是实测保证','单次测速不代表机器的保底速度','不享受优惠']:
            self.assertFalse(dialog.commercial_reason(text),text)
            self.assertTrue(dialog.commercial_reason(text+'，我保证到账。'))

    def test_v144_changes_replace_selection_not_trials(self):
        import nc_assistant as a
        self.start()
        def saved():
            with self.a.monitor.db() as db:
                return dialog.nc_memory.load(self.a,db,('shop1',a.digest('u1'),'item1'),self.stamp)['summary']
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(tool='estimate_total')) as m:
            self.assertIn('72 元',self.ask_trial('一台啥价'))
            self.assertIn('144 元',self.ask_trial('改两台'))
            old=saved()['bundle']
            self.assertIn('72 元',self.ask_trial('假如改回一台呢'))
            self.assertEqual(saved()['bundle'],old)
            self.assertIn('01-24',self.ask_trial('又改回一台'))
            self.assertNotIn('bundle',saved())
            slot=saved()['slot']
            for q in ('如果两台呢','两台多少钱','两台一共多少'):
                self.assertIn('144 元',self.ask_trial(q))
                self.assertEqual(slot,saved()['slot'])
            self.assertIn('72 元',self.ask_trial('总价再说下'))
            self.assertIn('72 元',self.ask_trial('我只是问问续租价格'))
            self.assertIn('统一',self.ask_trial('续租打折不'))
            self.assertIn('72 元',self.ask_trial('最低多少'))
            self.assertIn('01-24',self.ask_trial('行就一台'))
            self.assertIn('请勿下单',self.ask_trial('咋付款'))
            m.assert_not_called()
        with self.a.monitor.db() as db:
            for t in ('nc_orders','nc_purchase_prompt','nc_purchase_hold','nc_intent','nc_renewals'):
                self.assertFalse(db.execute('SELECT 1 FROM '+t).fetchone(),t)

    def test_v144_consistent_tools_and_verified_price(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete') as m:
            self.ask_trial('来两台')
            for q,tool,expected in [('你这配置呢','spec','320'),('这个量咋算','traffic','120'),
                                    ('能抹个零不','discount','统一'),('后面想继续用呢','renew_policy','续'),
                                    ('要付几个银子来着','current_total','144 元'),
                                    ('看下我选的','previous','01-26'),('馒头有什么限制','site_rules','馒头')]:
                m.return_value=dict(tool=tool)
                self.assertIn(expected,self.ask_trial(q),q)
                payload=m.call_args.args[2]
                self.assertEqual(payload['tools'],dialog.read_tools(False,'u1'))
                self.assertEqual(payload['summary']['此前报价台数（未锁定）'],2)
            m.return_value=dict(tool='estimate_total',text='合计1元')
            result=self.ask_trial('那如果凑够两台要几个银子')
            self.assertIn('144 元',result)
            self.assertNotIn('1元',result)
            self.assertIn('144 元',self.ask_trial('总价再说下'))

    def test_v144_recheck_after_sold_and_expired(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.assertIn('01-24',self.ask_trial('行就一台'))
            with self.a.monitor.db() as db:
                db.execute('UPDATE servers SET reset_day=26 WHERE reset_day=24')
            reply=self.ask_trial('总价再说下')
            self.assertIn('变化',reply)
            self.assertNotIn('01-26',reply)
            self.assertIn('144 元',self.ask_trial('改两台'))
            self.now+=base.timedelta(seconds=901)
            self.stamp=int(self.now.timestamp()*1000)
            self.assertNotIn('144 元',self.ask_trial('总价再说下'))

    def test_v144_lease_tool_scope(self):
        import nc_renewal
        self.action('save',**self.form)
        sid=self.add(rented=1)
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_name='old' WHERE id=?",(sid,))
            row=list(nc_renewal.tenants(self.a,db,'shop1',self.now))[-1]
        self.client.post('/sales/tenants',data=dict(sid=str(sid),buyer='u2',verified='1',check=row['check'],_csrf=self.token))
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(tool='lease_info')) as m:
            answer=self.ask_trial('手头一台还想接着用')
            self.assertIn('绑定',answer)
            self.assertNotIn('01-26',answer)
            self.assertNotIn('u2',str(m.call_args.args[2]))
        self.assertNotIn('lease_info',dialog.read_tools(False,None))
        for tool in ['pay','ship','reserve','change','cancel','renew','transfer']:
            self.assertIsNone(dialog.writer_check(dict(tool=tool),dialog.read_tools(False,'u1'))[0])
        for field in ('buyer','sku','units','price','shop','item'):
            self.assertIsNone(dialog.writer_check({'tool':'lease_info',field:'u2'},dialog.read_tools(False,'u1'))[0])

    def test_v144_calculations_and_topic(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None) as m:
            self.assertIn('4.44 天',self.ask_trial('120T满速跑多久'))
            answer=self.ask_trial('限速80一天上传多少')
            self.assertIn('6.912 TB',answer)
            self.assertIn('864 GB',answer)
            self.assertIn('6.912 TB',self.ask_trial('换成80 MB/s一天能传多少'))
            self.assertNotIn('864 GB',self.ask_trial('80 MB/s 一天能传多少'))
            m.assert_not_called()
        self.assertFalse(dialog.nc_consult.transfer_answer('120T满速跑多久',dialog.nc_knowledge.DEFAULTS['g12']))
        text='记得，你想接着问哪一块？'
        self.assertEqual(dialog.writer_check(dict(text=text,tool=None),[])[0],('chat',text))
        for add in ['一块钱','一台10块','我给你打折','已帮你锁定','看 bad.example']:
            self.assertIsNone(dialog.writer_check(dict(text=text+add),[])[0],add)

    def test_v144_short_confirmation_after_trial(self):
        self.start()
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=None):
            self.assertIn('144 元',self.ask_trial('来两台'))
            self.assertIn('72 元',self.ask_trial('如果一台可以吗'))
            self.assertIn('几台',self.ask_trial('好'))
            self.assertIn('144 元',self.ask_trial('总价再说下'))
            self.assertIn('01-24',self.ask_trial('不要两台了，改回一台'))
            self.assertIn('72 元',self.ask_trial('确认'))
            self.assertIn('请勿下单',self.ask_trial('怎么付款'))
        with self.a.monitor.db() as db:
            for table in ('nc_purchase_hold','nc_purchase_prompt','nc_orders'):
                self.assertFalse(db.execute('SELECT 1 FROM '+table).fetchone())

    def test_v144_lease_diagnostics_do_not_expose_tenant(self):
        import nc_assistant as a
        self.start()
        with self.a.monitor.db() as db:
            db.execute('UPDATE nc_memo_config SET debug_until=?',(self.stamp+60000,))
        with patch.dict(os.environ,NC_DIALOGUE_MODE='C'),patch('nc_support.complete',return_value=dict(tool='lease_info')):
            self.ask_trial('要两台')
            self.assertIn('绑定',self.ask_trial('手头一台还想接着用'))
        with self.a.monitor.db() as db:
            memory=dialog.nc_memory.load(self.a,db,('shop1',a.digest('u1'),'item1'),self.stamp)
            trace=memory['debug'][-1]
            self.assertEqual(trace['answer'],'（已隐藏）')
            self.assertEqual(trace['drafts'][0]['intent'],'lease_info')
            self.assertEqual(memory['summary']['bundle']['units'],2)
            self.assertNotIn('手头一台',str(memory))
        msg=dict(direction='outgoing',status='sent',sent_at=99,message_type='text',content='原机到 2027-01-24 01:00（北京时间），续一期 72 元。')
        self.assertEqual(dialog.nc_memory.merge(a,[],[msg],'u1',100,0,0),[])
