import unittest
from unittest.mock import patch

import nc_knowledge as kb
import nc_support
from test_nc_sales import SalesFixture

PAGE = '/sales/knowledge'


class KnowledgeTests(SalesFixture, unittest.TestCase):
    def post(self, tab='case', **data):
        form = dict(action='save', revision='0', _csrf=self.token, enabled='1')
        form.update(data)
        return self.client.post(PAGE+'?tab='+tab, data=form)

    def test_private_read_only_seed(self):
        self.assertEqual(self.a.public_app.test_client().get(PAGE).status_code, 404)
        self.assertEqual(self.a.app.test_client().get(PAGE).status_code, 302)
        self.assertEqual(self.client.post(PAGE).status_code, 403)
        for tab in kb.TABS:
            page = self.client.get(PAGE+'?tab='+tab)
            self.assertEqual(page.status_code, 200)
            self.assertIn('no-store',page.headers['Cache-Control'])
        self.assertFalse(nc_support.path_for(self.a).exists())

    def test_preview_no_network(self):
        self.add()
        with patch('nc_support.classify', side_effect=AssertionError):
            page = self.post('preview', product='rs', question='不满月啊？').get_data(as_text=True)
        for value in ('72 元', '分组库存快照', '1 台', '参考案例', '不到一个月', '120T 满流量'):
            self.assertIn(value, page)
        self.assertIn('VPS1000 G12</option>',page)
        self.assertNotIn('G12',page.split('</form>')[-1])
        for value in ('machine-private-', '192.0.2.', 'private@example.com'):
            self.assertNotIn(value, page)
        self.assertFalse(nc_support.path_for(self.a).exists())

    def test_round_five(self):
        data = kb.initial()
        for question in ('怎么交易？','直接下单吗','不满月啊','有满月的吗？','嗯','好，先不要'):
            self.assertTrue(any(k.startswith('参考案例') for k,v in kb.assemble(data,'rs',question)))
        for model, forbidden in [('rs','滚动过去'),('g12','120T')]:
            self.assertNotIn(forbidden,str(kb.assemble(data,model,'不满月啊')))
        self.assertIn('十几分钟',self.post('preview',product='rs',question='最长休眠时间').get_data(as_text=True))

    def test_existing_library_and_conflict(self):
        self.client.post('/sales/settings',data=dict(_csrf=self.token,action='add',title='原资料',
                          keywords='原资料',answer='保留内容',published='1'))
        self.assertEqual(self.post('persona',key='persona',body='新语气').status_code,303)
        self.assertEqual(self.post('persona',key='persona',body='覆盖').status_code,409)
        self.assertEqual(kb.load(self.a)[1]['persona']['body'],'新语气')
        self.assertEqual(nc_support.settings(self.a)['faqs'][0]['answer'],'保留内容')
        self.assertEqual(self.post('policy',key='priority',body='不显示',title='规则',enabled='',revision=1).status_code,303)
        self.assertNotIn('不显示',str(kb.assemble(kb.load(self.a)[1],'rs','现在有货吗')))

    def test_product_lifecycle(self):
        args = dict(title='新型号',spec='配置',price='价格',traffic='流量',body='说明')
        self.assertEqual(self.post('product',**args).status_code,303)
        key = next(k for k,v in kb.load(self.a)[1].items() if v['title']=='新型号')
        self.assertEqual(self.post('product',revision=1,**args).status_code,200)
        self.assertEqual(kb.load(self.a)[0],1)
        self.assertEqual(self.post(scope=key,title='如何使用',body='<script>alert(1)</script>',revision=1).status_code,303)
        case = next(k for k,v in kb.load(self.a)[1].items() if v['scope']==key)
        page = self.post('preview',product=key,question='如何使用').get_data(as_text=True)
        self.assertIn('&lt;script&gt;',page)
        self.post('product',key=key,action='delete',revision=2)
        self.assertIn(key,kb.load(self.a)[1])
        self.post(key=case,action='delete',revision=2)
        self.post('product',key=key,action='delete',revision=3)
        self.assertNotIn(key,kb.load(self.a)[1])

    def test_defaults_round_trip(self):
        for index,(key,e) in enumerate(kb.initial().items()):
            args = {name:e[name] for name,_,_ in kb.FIELDS[e['kind']]}
            response = self.post(e['kind'],key=key,revision=index,scope=e['scope'],**args)
            self.assertEqual(response.status_code,303,key)
        self.assertEqual(kb.load(self.a)[1],kb.initial())

    def test_reject(self):
        for body in ('user@example.com','Bearer mykey','1.2.3.4','https://example.com','x'*601,''):
            self.post(title='案例',body=body)
        self.assertEqual(self.post(key='rs',action='delete').status_code,400)
        self.assertEqual(self.post('persona',key='persona',action='delete').status_code,400)
        self.assertEqual(self.post(scope='none',title='问题',body='内容').status_code,400)
        self.assertEqual(kb.load(self.a)[0],0)

    def test_upgrade_sections_and_correction_scope(self):
        import json
        old={k:e for k,e in kb.initial().items() if e['kind'] not in kb.LIBRARY}
        old['persona']['body']='保留我的语气'
        with nc_support.writer(self.a) as db:
            db.execute('CREATE TABLE merchant_context(id INTEGER PRIMARY KEY,revision INTEGER,doc TEXT)')
            db.execute('INSERT INTO merchant_context VALUES(1,7,?)',(json.dumps(old),))
        version,entries=kb.load(self.a)
        self.assertEqual(version,7)
        self.assertEqual(entries['persona']['body'],'保留我的语气')
        self.assertTrue(set(kb.LIBRARY)<={e['kind'] for e in entries.values()})
        self.assertEqual(self.post('site',scope='rs',title='模拟站',body='示例规则',revision=7).status_code,303)
        self.assertEqual(self.post('case',scope='rs',title='怎么用模拟站',body='示范回复',revision=8).status_code,303)
        entries=kb.load(self.a)[1]
        for text in ['示例规则','示范回复']:
            self.assertIn(text,str(kb.assemble(entries,'rs','怎么用模拟站')))
            self.assertNotIn(text,str(kb.assemble(entries,'g12','怎么用模拟站')))

    def test_upgrade_preserves_shop_changes_and_removals(self):
        import json
        old={k:v for k,v in kb.initial().items() if k not in kb.ADDITIONS}
        old['rs']['spec']='自定义配置'
        old['local']=dict(kind='policy',enabled=True,title='追问只答新增信息',body='自定义内容',scope='')
        with nc_support.writer(self.a) as db:
            db.execute('CREATE TABLE merchant_context(id INTEGER PRIMARY KEY,revision INTEGER,doc TEXT)')
            db.execute('CREATE TABLE merchant_library_v21(version INTEGER PRIMARY KEY)')
            db.execute('INSERT INTO merchant_context VALUES(1,4,?)',(json.dumps(old),))
        version,entries=kb.load(self.a)
        self.assertEqual(version,4)
        self.assertEqual(entries['rs']['spec'],'自定义配置')
        self.assertEqual(entries['local']['body'],'自定义内容')
        self.assertNotIn('brief_followups',entries)
        self.assertIn('site_vip_scope',entries)
        self.assertEqual(self.post('site',key='site_vip_scope',revision=4,action='delete').status_code,303)
        self.assertNotIn('site_vip_scope',kb.load(self.a)[1])
