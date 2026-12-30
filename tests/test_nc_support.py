import json
import os
import re
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

from test_nc_sales import SalesFixture
import nc_sales
import nc_support as support


class SupportTests(SalesFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.remote = self.a.app.test_client()
        self.path = support.path_for(self.a)
        self.base = '/api/v1/sales/'

    def change(self, action, **args):
        return self.client.post('/sales/settings', data=dict(_csrf=self.token, action=action, **args))

    def issue(self, scope='all'):
        response = self.change('issue', name='sales-client', scope=scope)
        self.assertEqual(response.status_code, 200)
        self.assertIn('no-store', response.headers['Cache-Control'])
        token = re.search(r'ncs_[a-zA-Z0-9_-]{43}', response.get_data(as_text=True))[0]
        self.assertNotIn(token.encode(), self.path.read_bytes())
        self.assertNotIn(token.encode(), self.client.get('/sales/settings?tab=api').data)
        return {'Authorization': 'Bearer ' + token}

    def query(self, headers, q, route='reply'):
        return self.remote.post(self.base + route, headers=headers, json=dict(question=q))

    def test_off_and_isolated(self):
        for tab in ['faq', 'api', 'ai']:
            self.assertEqual(self.client.get('/sales/settings?tab=' + tab).status_code, 200)
        self.assertEqual(self.remote.get('/sales/settings').status_code, 302)
        self.assertEqual(self.client.post('/sales/settings', data={'action': 'issue'}).status_code, 403)
        self.assertEqual(self.client.get(self.base + 'inventory').status_code, 401)
        self.assertEqual(self.query({}, '库存').status_code, 401)
        public = self.a.public_app.test_client()
        for path in ['/sales/settings', self.base+'inventory', self.base+'reply', self.base+'knowledge']:
            self.assertEqual(public.get(path).status_code, 404)
        self.assertFalse(self.path.exists())

    def test_permissions_and_revoke(self):
        inv = self.issue('inventory')
        kb = self.issue('support')
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.query(inv, 'G12').status_code, 403)
        self.assertEqual(self.query(inv, '休眠', 'knowledge').status_code, 403)
        self.assertEqual(self.remote.get(self.base+'inventory', headers=kb).status_code, 403)
        self.assertEqual(self.remote.get('/api/v1/pt-configs', headers=inv).status_code, 401)
        self.assertEqual(self.remote.get('/api/v1/instances', headers=kb).status_code, 401)
        self.assertEqual(self.remote.get(self.base+'inventory', headers=inv).status_code, 200)
        self.change('revoke', id=1)
        self.assertEqual(self.remote.get(self.base+'inventory', headers=inv).status_code, 401)
        self.assertIn('十几分钟', self.query(kb, '最长休眠时间', 'knowledge').json['answer'])

    def test_structured_stock_no_private_fields(self):
        for _ in range(2):
            self.add()
        self.add(2, 1)
        headers = self.issue()
        with patch.object(self.a, 'decrypt_credential', side_effect=AssertionError):
            r = self.remote.get(self.base+'inventory', headers=headers)
        self.assertIn('no-store', r.headers['Cache-Control'])
        g, h = r.json['groups']
        self.assertEqual(set(g), {'group_id', 'model', 'price', 'slots'})
        self.assertEqual(g['slots'][0]['count'], 2)
        self.assertIsNone(g['slots'][0]['start'])
        self.assertTrue(h['slots'][0]['start'].endswith('+08:00'))
        self.assertLess(h['slots'][0]['start'], h['slots'][0]['end'])
        self.assertEqual(r.json['stock'], 2)
        self.assertNotIn('private', r.get_data(as_text=True))
        self.assertNotIn('192.0.2', r.get_data(as_text=True))
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET next_rent_status='reserved' WHERE server_group_id=2")
        self.assertEqual(self.remote.get(self.base+'inventory', headers=headers).json['future'], 0)

    def test_faq_publish_edit_conflict_delete(self):
        h = self.issue()
        data = dict(title='有没有预装服务', keywords='开箱即用，预装软件', answer='内部草稿')
        self.change('add', **data)
        self.assertTrue(self.query(h, '预装软件', 'knowledge').json['needs_human'])
        data.update(answer='以交付清单为准', published=1)
        self.change('edit', id=1, revision=1, **data)
        self.assertEqual(self.query(h, '开箱即用吗').json['answer'], data['answer'])
        self.change('delete', id=1, revision=1)
        self.assertEqual(self.query(h, '预装软件').json['answer'], data['answer'])
        self.change('delete', id=1, revision=2)
        self.assertTrue(self.query(h, '开箱即用吗').json['needs_human'])

    def test_admin_only_and_validation(self):
        h = self.issue()
        self.assertEqual(self.remote.post(self.base+'reply', headers=h, data='text').status_code, 415)
        for data in [{}, [], {'question': 0}, {'question': ' '}, {'question': 'a'*301},
                     {'question': 'x', 'model': 'other'}, {'question': '\ud800'}]:
            self.assertEqual(self.remote.post(self.base+'reply', headers=h, json=data).status_code, 400)
        self.assertEqual(self.query(h, 'x'*4096).status_code, 413)
        self.assertEqual(self.remote.get(self.base+'inventory?key=x', headers=h).status_code, 400)
        self.assertEqual(self.query(h, '我的机器什么时候到期').json['needs_human'], True)
        self.assertIn('历史', self.query(h, 'MT 能刷吗').json['source'])
        self.change('add', title='<script>test</script>', answer='text')
        self.assertIn(b'&lt;script&gt;test', self.client.get('/sales/settings').data)

    def test_budget_and_bad_database(self):
        q = support.Quota()
        with patch.object(support, 'monotonic', return_value=0):
            self.assertTrue(q.allow(1, 1))
            self.assertFalse(q.allow(1, 1))
            self.assertTrue(q.allow(2, 1))
        with patch.object(support, 'monotonic', return_value=61):
            self.assertTrue(q.allow(1, 1))
        headers = self.issue()
        with patch.object(support.Quota, 'allow', return_value=False):
            self.assertEqual(self.query(headers, '查询').status_code, 429)
        self.add()
        self.path.write_bytes(b'invalid')
        self.assertEqual(self.query(headers, '咨询').status_code, 503)
        self.assertIn('现货 1 台', self.ask('有货吗'))
        self.assertEqual(self.a.public_app.test_client().get('/').status_code, 200)

    def test_private_local_and_stale_secrets(self):
        self.add()
        h = self.issue()
        self.change('model', model='fixture', secret='test-credential-123', enabled='1')
        self.assertNotIn(b'test-credential-123', self.path.read_bytes())
        self.assertNotIn(b'test-credential-123', self.client.get('/sales/settings?tab=ai').data)
        with patch.object(support, 'classify', side_effect=AssertionError):
            for q in ['邮箱', '退款', '有人用 192.0.2.1', '我租的到期了吗', 'API key', '12345678901']:
                self.assertTrue(self.query(h, q).json['needs_human'])
            self.assertIn('RS1000', self.query(h, '库存').json['answer'])
            self.assertTrue(self.query(h, '陌生问题', 'knowledge').json['needs_human'])
            self.assertEqual(self.client.post('/sales', data={
                '_csrf': self.token, 'question': '陌生问题', 'local': '1'}).status_code, 200)
        with patch.dict(os.environ, NC_SALES_AI_URL='https://example.org/changed'):
            self.assertFalse(support.settings(self.a)['enabled'])
            self.change('model', model='fixture', enabled='1')
            self.assertFalse(support.settings(self.a)['enabled'])
        self.change('clear')
        self.assertFalse(support.settings(self.a)['configured'])

    def test_local_model_roundtrip(self):
        seen = []
        class Model(BaseHTTPRequestHandler):
            pick = '{"pick":"f1"}'

            def log_message(self, *args):
                pass

            def do_POST(self):
                seen.append((self.path, self.headers.get('Authorization'),
                             json.loads(self.rfile.read(int(self.headers['Content-Length'])))))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(dict(choices=[dict(message=dict(content=self.pick))])).encode())

        server = HTTPServer(('127.0.0.1', 0), Model)
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        self.addCleanup(server.server_close)
        self.addCleanup(th.join, 2)
        self.addCleanup(server.shutdown)
        with patch.dict(os.environ, NC_SALES_AI_URL=f'http://127.0.0.1:{server.server_port}/v1/chat/completions'):
            h = self.issue()
            self.change('add', title='是否有安装服务', answer='可按清单安装', published='1')
            self.change('add', title='未公开问答', answer='draft')
            self.change('model', model='fixture', secret='local-test')
            self.assertEqual(self.query(h, '小白到手能直接用不').json['engine'], 'local')
            self.assertFalse(seen)
            self.change('model', model='fixture', enabled=1)
            data = self.query(h, '小白到手能直接用不').json
            self.assertEqual(data['engine'], 'ai')
            self.assertEqual(data['answer'], '可按清单安装')
            path, auth, body = seen[0]
            self.assertEqual((path, auth), ('/v1/chat/completions', 'Bearer local-test'))
            self.assertNotIn('未公开问答', str(body))
            self.assertNotIn('可按清单安装', str(body))
            self.assertNotIn('private@example.com', str(body))
            Model.pick = '{"pick":"f2"}'
            self.assertEqual(self.query(h, '陌生问题').json['engine'], 'fallback')
            Model.pick = '保证有货，免费赠送'
            data = self.query(h, '陌生问题').json
            self.assertTrue(data['needs_human'])
            self.assertNotIn('赠送', data['answer'])
            Model.pick = '{"pick":"stock"}'
            self.add()
            self.assertIn('现货 1 台', self.query(h, '手头能开一台不').json['answer'])
            self.assertEqual(self.change('test').status_code, 303)
            with patch.object(support.http.client.HTTPConnection, 'request', side_effect=TimeoutError):
                self.assertTrue(self.query(h, '陌生问题').json['needs_human'])

    def test_short_questions_and_review(self):
        h = self.issue()
        self.add(2)
        for text in ['G12', '还有多少台', 'G12 啥价']:
            data = self.query(h, text).json
            self.assertIn('现货 1 台', data['answer'])
            self.assertTrue(data['needs_human'])
        self.assertIn('Vertex', self.query(h, 'VT怎么用').json['answer'])
        self.assertTrue(self.query(h, '馒头能刷吗').json['needs_human'])

    def test_custom_heading_and_invalid_target(self):
        with patch.dict(os.environ, NC_SALES_AI_URL='http://example.com/chat'):
            self.assertEqual(support.endpoint(), '')
        doc = dict(url='', sites=[], pages=[dict(title='实例', slug='demo',
                   body='<p>导语</p><h2>如何修改语言</h2><p>进入设置</p>')])
        result = nc_sales.answer(self.a, '修改语言', [], doc, {}, self.now, {'faqs': [], 'enabled': False})
        self.assertIn('进入设置', result['answer'])
        self.assertNotIn('导语', result['answer'])

    def test_v133_compare_fixed_prompts(self):
        with patch.dict(os.environ,NC_CUBENCE_FAILOVER='1',NC_SALES_AI_URL=support._CUBENCE[0]),patch(
                'nc_support.http.client.HTTPSConnection') as transport:
            self.change('model',model='one',backup='two',secret='secret-never-render')
            cfg=support.settings(self.a,True)
            self.assertFalse(cfg['enabled'])
            self.assertEqual(cfg['backup'],'two')
            self.assertIn('模型测速',self.client.get('/sales/settings?tab=ai').get_data(as_text=True))
            form=dict(candidate='three',route='standby',case='site',paid=1,question='untrusted-buyer')
            conn=transport.return_value
            response=conn.getresponse.return_value.__enter__.return_value
            response.status=200
            response.read.return_value=json.dumps({'choices':[{'message':{'content':'{"text":"馒头是黑盒。"}'}}]}).encode()
            html=self.change('compare',**form).get_data(as_text=True)
            self.assertIn('馒头是黑盒。',html)
            self.assertNotIn('secret-never-render',html)
            self.assertEqual([x.args[0] for x in transport.call_args_list],['api-lb.cubence.ai','api.cubence.ai'])
            sent=[json.loads(c.args[2]) for c in conn.request.call_args_list]
            self.assertEqual([c['model'] for c in sent],['one','three'])
            self.assertEqual(sent[0]['messages'],sent[1]['messages'])
            self.assertNotIn('untrusted-buyer',str(sent))
            self.assertEqual(support.settings(self.a,True),cfg)
            self.change('clear')
            self.assertFalse(support.settings(self.a,True)['backup'])

    def test_v133_invalid_compare_no_call(self):
        with patch.dict(os.environ,NC_CUBENCE_FAILOVER='0'),patch('nc_support.complete') as complete:
            self.change('model',model='one',secret='test')
            form=dict(candidate='two',case='price',route='primary',paid=1)
            for changes in (dict(route='standby'),dict(paid=0),dict(candidate='bad id'),dict(case='arbitrary')):
                self.assertEqual(self.change('compare',**{**form,**changes}).status_code,303)
            complete.assert_not_called()
            self.change('model',model='changed',backup='bad id')
            self.assertEqual(support.settings(self.a,True)['model'],'one')
