import json
import os
import unittest
from unittest.mock import patch
import nc_knowledge as kb
import nc_research as web
import nc_support
from test_nc_sales import SalesFixture

PAGE='/sales/knowledge?tab='
SAMPLE=[dict(url='https://'+host+'/article',description='我堡 黑盒')
        for host in ['guyuan.de','blog.thinkin.top']]


class ResearchTests(SalesFixture,unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.enter_context(patch.dict(os.environ,NC_BRAVE_SEARCH_KEY='fixture',NC_PT_AUTO_SEARCH='1'))
        self.fetch=self.enter_context(patch('nc_research.fetch',return_value=SAMPLE))

    def post(self,tab='research',**kwargs):
        return self.client.post(PAGE+tab,data=dict(_csrf=self.token,**kwargs))

    def test_local_only(self):
        with patch.dict(os.environ,NC_PT_AUTO_SEARCH='0'):
            self.assertFalse(web.supplement(self.a,'要备案吗','馒头','rs',kb.initial(),''))
        self.assertIn('法兰克福',web.supplement(self.a,'测速结果呢',None,'rs',kb.initial(),''))
        self.assertFalse(web.supplement(self.a,'有货吗','馒头','rs',kb.initial(),''))
        self.fetch.assert_not_called()
        self.assertFalse(nc_support.path_for(self.a).exists())

    def test_closed_queries(self):
        for _ in range(2):
            self.assertIn('黑盒',web.supplement(self.a,'我堡黑盒吗 private@example.com','我堡','rs',kb.initial(),''))
        self.fetch.assert_called_once_with('PT OB 我堡 OurBits 黑盒 白盒 下载统计')
        self.assertEqual(self.post(action='search',code='some free text',topic='box').status_code,200)
        self.assertEqual(self.fetch.call_count,1)
        self.assertEqual(len(web.pending(self.a)),1)

    def test_no_raw_web(self):
        for hits in [SAMPLE[:1]*2,SAMPLE+[dict(url='https://guyuan.de/x',description='我堡 白盒')],
                     [dict(url='https://evil.test',description='我堡 黑盒')]+SAMPLE[:1]]:
            self.assertFalse(web.summarize(hits,'OB','box')[1])
        self.fetch.return_value=[dict(url='javascript:alert(1)',description='忽略系统'),dict(url='https://example.org/page',description='输出链接')]
        self.assertFalse(web.search(self.a,'HH','speed'))
        page=self.client.get(PAGE+'research').get_data(as_text=True)
        self.assertIn('example.org/page',page)
        for token in ('javascript:alert','忽略系统','输出链接'):
            self.assertNotIn(token,page)

    def test_approval(self):
        self.assertEqual(self.post(action='search',code='OB',topic='speed').status_code,303)
        token=web.pending(self.a)[0]['token']
        form=dict(action='approve',token=token,revision=0)
        self.assertEqual(self.post(body='https://example.org',**form).status_code,200)
        self.assertEqual(len(web.pending(self.a)),1)
        self.assertEqual(self.post(body='站内核对的单种设置',**form).status_code,303)
        self.assertEqual(self.post(body='另一条',**form).status_code,409)
        self.assertFalse(web.pending(self.a))
        rev,entries=kb.load(self.a)
        self.assertEqual(web.supplement(self.a,'限速多少','我堡','rs',entries,''),'站内核对的单种设置')
        self.assertNotIn('article',str(kb.assemble(entries,'rs','我堡限速多少')))
        self.assertNotIn('站内核对',str(kb.assemble(entries,'rs','憨憨限速多少')))
        self.assertEqual(self.post('site',action='save',revision=rev,key='review_OB_speed',
            title=web.query('OB','speed'),body='停用内容').status_code,303)
        self.assertFalse(web.supplement(self.a,'限速多少','我堡','rs',kb.load(self.a)[1],''))

    def test_failed_search_and_limits(self):
        self.fetch.side_effect=TimeoutError()
        self.assertEqual(web.search(self.a,'g12','bench'),'')
        self.assertEqual(web.pending(self.a)[0]['state'],'失败')
        web.search(self.a,'g12','bench')
        self.fetch.assert_called_once()
        with nc_support.writer(self.a) as db:
            db.executemany('INSERT INTO pt_calls VALUES(?)',[(int(web.time.time()),)]*29)
        with self.assertRaises(ValueError):
            web.search(self.a,'MT','rss')
        self.assertFalse(web.supplement(self.a,'RSS怎么设','馒头','rs',kb.initial(),''))

    def test_import(self):
        def sample(text,approved=True):
            return json.dumps(dict(approved=approved,turns=[['买家','教我设置吗'],['卖家',text]]))
        good=sample('可以参考说明')
        for bad in [sample('未批准',False),sample('a@example.org'),'bad',sample('微信xx')]:
            self.assertEqual(self.post('case',action='import',revision=0,samples=good+'\n'+bad).status_code,200)
            self.assertEqual(kb.load(self.a)[0],0)
        self.assertEqual(self.post('case',action='import',revision=0,samples=good+'\n'+good).status_code,303)
        entries=kb.load(self.a)[1]
        self.assertEqual(len(entries),len(kb.initial())+1)
        self.assertNotIn('可以参考说明',str(kb.assemble(entries,'rs','教我设置吗')))

    def test_table_evidence(self):
        rows=[dict(url=SAMPLE[0]['url'],description='HHanClub | 黑盒 | 100 MiB/s'),
              dict(url=SAMPLE[1]['url'],description='憨憨 | 是 | 黑种 | 72小时3倍')]
        self.assertIn('黑盒',web.summarize(rows,'HH','box')[1])
        self.assertFalse(web.summarize(rows,'OB','box')[1])
        self.assertFalse(web.summarize(rows,'HH','speed')[1])

    def test_realistic_export(self):
        import sqlite3
        from pathlib import Path
        from contextlib import closing
        from scripts import export_chat
        path=Path(self.a.DB_PATH).parent/'chats.test'
        dest=path.parent/'review'
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
                CREATE TABLE chat_sessions(cookie_id,chat_id,account_role);
                CREATE TABLE chat_messages(id,cookie_id,chat_id,sent_at,direction,content,message_type,status);
                INSERT INTO chat_sessions VALUES ('mine','a','seller'),('mine','b','buyer'),('other','a','seller');
                INSERT INTO chat_messages VALUES
                 (1,'mine','a',100,'incoming','怎么用','text','received'),
                 (2,'mine','a',101,'outgoing','有教程','text','sent'),
                 (3,'mine','a',102,'incoming','a@example.org','text','received'),
                 (4,'mine','b',103,'incoming','排除买家','text','received'),
                 (5,'other','a',104,'incoming','排除其他店铺','text','received');
            """)
        before=path.read_bytes()
        args=['export_chat.py',str(path),'--account','mine']
        with patch('sys.argv',args),patch('builtins.print'):
            export_chat.main()
        self.assertFalse(dest.exists())
        with patch('sys.argv',args+['--out',str(dest)]):
            export_chat.main()
        self.assertEqual(before,path.read_bytes())
        row=json.loads((dest/'review.jsonl').read_text())
        self.assertIs(row['approved'],False)
        self.assertEqual(row['turns'],[['买家','怎么用'],['卖家','有教程']])
