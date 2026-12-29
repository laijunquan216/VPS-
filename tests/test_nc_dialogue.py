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
                                    item='item1',question='有货吗',generate=1))
        self.assertIn('AI 生成',response.get_data(as_text=True))
        self.assertFalse(self.sent)
        self.step()
        self.assertIn('我刚查了下，RS1000',self.sent[0])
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
            self.assertEqual(m.call_count,1)
