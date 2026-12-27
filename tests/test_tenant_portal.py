import io
import os
import secrets
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack, closing
from unittest.mock import patch

from cryptography.fernet import Fernet
from PIL import Image

import tenant_portal as portal


class TenantTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        tmp = stack.enter_context(tempfile.TemporaryDirectory())
        stack.enter_context(patch.dict(os.environ, FLASK_SECRET=secrets.token_hex(32),
                                     PANEL_CREDENTIAL_KEY=Fernet.generate_key().decode()))
        import app
        self.a = app
        stack.enter_context(patch.object(app, 'DB_PATH', os.path.join(tmp, 'panel.db')))
        stack.enter_context(patch.object(app, '_write_initial_admin_password'))
        app.init_db()
        with app.monitor.db() as db:
            db.execute("""INSERT INTO servers(name,ip,ssh_port,ssh_user,ssh_password,reset_day,renter_email)
                          VALUES('internal-id','192.0.2.7',22,'root',?,24,'private@example.com')""",
                       (app.encrypt_credential('private-pass'),))
        self.c = app.app.test_client()
        self.pub = app.public_app.test_client()
        token = secrets.token_hex(32)
        with self.c.session_transaction() as s:
            s.update(logged_in=True, _csrf=token)
        self.headers = {'X-CSRF-Token': token}
        self.version, self.doc = self.state()

    def state(self):
        with closing(portal.connect(self.a)) as db:
            return portal.read(db)

    def save(self, status=200):
        r = self.c.post('/tutorials/save', headers=self.headers, json=dict(version=self.version, doc=self.doc))
        self.assertEqual(r.status_code, status)
        if status == 200:
            self.version, self.doc = r.json['version'], r.json['doc']

    def upload(self):
        f = io.BytesIO()
        Image.new('RGB', (18, 20), 'blue').save(f, 'PNG')
        f.seek(0)
        r = self.c.post('/tutorials/upload', headers=self.headers, data={'image': (f, 'image.png')})
        self.assertEqual(r.status_code, 200)
        return r.json['key']

    def home(self):
        resp = self.pub.get('/')
        self.assertEqual(resp.status_code, 200)
        return resp.get_data(as_text=True)

    def test_admin_only_and_csrf(self):
        anon = self.a.app.test_client()
        for path in ('/tutorials', '/tutorials/backup', '/tutorials/media/x'):
            self.assertEqual(self.pub.get(path).status_code, 404)
            self.assertEqual(anon.get(path).status_code, 302)
        for path in ('save', 'upload', 'restore', 'remove/x'):
            route = '/tutorials/' + path
            self.assertEqual(self.pub.post(route).status_code, 404)
            self.assertEqual(anon.post(route).status_code, 302)
            self.assertEqual(self.c.post(route).status_code, 403)
        self.assertEqual(self.c.get('/tutorials').status_code, 200)
        self.assertEqual(self.c.post('/tutorials/save', headers={**self.headers, 'Sec-Fetch-Site': 'cross-site'}).status_code, 403)

    def test_public_seed_and_visibility(self):
        self.assertEqual(len(self.doc['pages']), 13)
        self.assertEqual(len(self.doc['sites']), 25)
        self.assertTrue(all(len(row) == 15 for row in self.doc['sites']))
        public = self.home()
        self.assertEqual(self.pub.get('/inventory').status_code, 200)
        self.assertIn('1 台现货', public)
        self.assertIn('馒头', public)
        self.assertNotIn('联系购买', public)
        for item in self.doc['pages']:
            r = self.pub.get('/docs/' + item['slug'])
            self.assertEqual(r.status_code, 200)
            public += r.get_data(as_text=True)
        for secret in ('/tutorials', '教程管理', 'internal-id', '192.0.2.7', 'private-pass', 'private@example.com'):
            self.assertNotIn(secret, public)

    def test_edit_persistence_and_concurrent_writers(self):
        self.doc.update(prices={'0': '99 元/月'}, contact='<example>', link='https://example.com/contact')
        self.doc['sites'][0][-1] = '新站点说明'
        self.save()
        self.a.init_db()
        page = self.home()
        for text in ('99 元/月', '&lt;example&gt;', 'https://example.com/contact', '新站点说明'):
            self.assertIn(text, page)
        self.version -= 1
        self.doc['contact'] = '过期修改'
        self.save(409)
        self.assertEqual(self.state()[1]['contact'], '<example>')
        self.doc.update(prices={}, contact='', link='')
        self.version += 1
        self.save()
        self.assertNotIn('99 元/月', self.home())
        self.assertNotIn('联系购买', self.home())

    def test_media_visibility_follows_publication(self):
        key = self.upload()
        src = '/docs/media/' + key
        self.assertEqual(self.c.get('/tutorials/media/' + key).mimetype, 'image/webp')
        self.assertEqual(self.pub.get(src).status_code, 404)
        item = dict(self.doc['pages'][0], title='SECRET_TITLE',
                    body=f'<p onclick="bad()">SECRET_BODY<img data-img="{key}" src="https://bad.test" onerror="bad()"></p>')
        slug = '/docs/' + item['slug']
        self.doc['drafts'].append(item)
        self.save()
        self.assertEqual(self.pub.get(src).status_code, 404)
        self.assertNotIn('SECRET_', self.home() + self.pub.get(slug).get_data(as_text=True))
        self.assertEqual(self.c.post('/tutorials/remove/' + key, headers=self.headers).status_code, 409)
        self.doc['pages'][0] = self.doc['drafts'].pop()
        self.save()
        html = self.pub.get(slug).get_data(as_text=True)
        self.assertIn(src, html)
        self.assertNotIn('bad()', html)
        self.assertNotIn('bad.test', html)
        self.assertEqual(self.pub.get(src).mimetype, 'image/webp')
        self.doc['drafts'].append(self.doc['pages'].pop(0))
        self.save()
        self.assertEqual(self.pub.get(src).status_code, 404)
        self.assertEqual(self.pub.get(slug).status_code, 404)
        self.doc['drafts'].clear()
        self.save()
        self.assertEqual(self.c.post('/tutorials/remove/' + key, headers=self.headers).status_code, 200)
        self.assertEqual(self.c.get('/tutorials/media/' + key).status_code, 404)

    def test_static_image_roundtrip(self):
        for fmt in ('JPEG', 'PNG', 'WEBP'):
            with self.subTest(fmt=fmt):
                buf = io.BytesIO()
                Image.new('RGB', (21, 7), 'green').save(buf, fmt)
                with Image.open(io.BytesIO(portal.encode_image(buf.getvalue()))) as image:
                    image.load()
                    self.assertEqual(image.format, 'WEBP')
                    self.assertEqual(image.size, (21, 7))
        animated = io.BytesIO()
        Image.new('RGBA', (3, 3), 'blue').save(animated, 'PNG', save_all=True,
                                               append_images=[Image.new('RGBA', (3, 3), 'red')])
        with self.assertRaisesRegex(ValueError, '静态 PNG'):
            portal.encode_image(animated.getvalue())

    def test_invalid_input_rollback(self):
        self.assertEqual(self.c.post('/tutorials/upload', headers=self.headers,
                                     data={'image': (io.BytesIO(b'<svg/>'), 'fake.jpg')}).status_code, 400)
        self.doc['link'] = 'javascript:alert(1)'
        self.save(400)
        self.doc['link'] = ''
        for body in ('<img src="https://example.org">', '<a href="javascript:x()">x</a>', '<![invalid]>'):
            self.doc['pages'][0]['body'] = body
            self.save(400)
        self.assertEqual(self.state()[0], self.version)

    def test_backup_restore(self):
        key = self.upload()
        self.doc['pages'][0]['body'] += f'<img data-img="{key}">'
        self.doc['contact'] = '原联系方式'
        self.save()
        backup = self.c.get('/tutorials/backup')
        archive = backup.data
        backup.close()
        self.doc['contact'] = '新联系方式'
        self.save()
        for payload, status in [(b'invalid', 400), (archive, 200)]:
            r = self.c.post('/tutorials/restore', headers=self.headers,
                            data={'archive': (io.BytesIO(payload), 'backup.zip'), 'version': self.version})
            self.assertEqual(r.status_code, status)
            self.assertIn('原联系方式' if status == 200 else '新联系方式', self.home())
        self.assertEqual(self.pub.get('/docs/media/' + key).mimetype, 'image/webp')

    def test_legacy_and_optional_delivery(self):
        row = self.a.get_server(1)
        base = 'title\nIP address: 192.0.2.7\nYour new root passwort is ROOT'
        render = lambda t: self.a.monitor.format_summary(row, base, None, t)
        template = '{名称}[[ {教程地址}]][[ {VT教程地址}]][[ {限速教程地址}]][[ {PT速查地址}]]'
        self.assertEqual(render(template), row['name'])
        self.doc['url'] = 'https://stock.example.com/inventory/'
        self.save()
        self.assertEqual(render(None), base)
        self.assertEqual(render('{IP} {root密码}'), '192.0.2.7 ROOT')
        text = render(template)
        for suffix in ('inventory#docs', 'inventory#pt', 'docs/vertex', 'docs/monitor'):
            self.assertIn('https://stock.example.com/' + suffix, text)
        self.doc['pages'].pop(0)
        self.save()
        self.assertNotIn('docs/vertex', render(template))

    def test_storage_failure_keeps_inventory_and_delivery(self):
        with patch.object(portal, 'connect', side_effect=sqlite3.OperationalError('unavailable')):
            with self.assertLogs(self.a.app.logger, level='ERROR'):
                self.assertIn('1 台现货', self.home())
                self.assertEqual(portal.delivery_links(self.a), {})

    def test_tutorial_practice_is_optional_and_scoped(self):
        html = self.pub.get('/docs/vertex').get_data(as_text=True)
        self.assertIn('新手从这里开始', self.home())
        for text in ('任务配置 → RSS 任务', '任务历史 → RSS 历史', 'RssUrl 列表',
                     '去 qB 核对', '最长休眠时间', '已上传', 'id="vt-practice"'):
            self.assertIn(text, html)
        self.assertNotIn('[[VT演练]]', html)
        self.doc['pages'][0]['body'] = '<p>我自己的教程</p>'
        self.doc['pages'][1]['body'] = '<p>[[VT演练]]</p>'
        self.save()
        self.assertNotIn('新手从这里开始', self.home())
        for slug in ('vertex', 'rules'):
            self.assertNotIn('id="vt-practice"', self.pub.get('/docs/' + slug).get_data(as_text=True))

    def test_illustrated_walkthrough_migration(self):
        import hashlib
        import tenant_guides
        page = self.doc['pages'][0]
        new_body = page['body']
        keys = portal.references([page])
        self.assertEqual(len(keys), 13)
        self.doc.update(contact='保留联系方式', prices={'1': '自定价格'})
        page.update(title='上版', body='<p>文字版</p>')
        digest = hashlib.sha256('上版\n<p>文字版</p>'.encode()).hexdigest()
        with closing(portal.connect(self.a)) as db, db:
            db.execute('DELETE FROM media')
            db.execute('UPDATE content SET doc=?', (portal.pack(self.doc),))
            db.execute('PRAGMA user_version=1')
        with patch.object(tenant_guides, 'PREVIOUS_VERTEX', digest):
            version, doc = self.state()
        self.assertEqual(version, self.version + 1)
        self.assertEqual(self.state(), (version, doc))
        self.assertEqual(doc['pages'][0]['body'], new_body)
        self.assertEqual(doc['pages'][1:], self.doc['pages'][1:])
        self.assertEqual(doc['prices'], self.doc['prices'])
        self.assertEqual(doc['contact'], self.doc['contact'])
        for key in keys:
            response = self.pub.get('/docs/media/' + key)
            self.assertEqual(response.mimetype, 'image/webp')
            with Image.open(io.BytesIO(response.data)) as pic:
                pic.load()
                self.assertFalse(pic.getexif())
        self.version, self.doc = version, doc
        self.doc['pages'][0]['body'] = '<p>新版自编教程</p>'
        self.save()
        shared = keys & portal.references(self.doc['pages'][1:])
        self.assertTrue(shared and keys - shared)
        for key in keys:
            self.assertEqual(self.pub.get('/docs/media/' + key).status_code, 200 if key in shared else 404)
        with closing(portal.connect(self.a)) as db, db:
            db.execute('PRAGMA user_version=1')
        self.assertEqual(self.state(), (self.version, self.doc))

    def test_all_guides_have_published_pictures(self):
        for page in self.doc['pages']:
            html = self.pub.get('/docs/' + page['slug']).get_data(as_text=True)
            keys = portal.references([page])
            self.assertTrue(keys, page['slug'])
            for key in keys:
                self.assertIn('/docs/media/' + key, html)
        for key in portal.references(self.doc['pages']):
            response = self.pub.get('/docs/media/' + key)
            self.assertEqual(response.mimetype, 'image/webp')
            with Image.open(io.BytesIO(response.data)) as pic:
                pic.load()
                self.assertFalse(pic.getexif())
        body = next(p['body'] for p in self.doc['pages'] if p['slug'] == 'schedule')
        for phrase in ('先等十几分钟', '重新计时', 'RSS 历史'):
            self.assertIn(phrase, body)
        self.assertNotIn('<table>', body)
        self.assertNotIn('<pre>', body)

    def test_v3_upgrade_adds_missing_media_once_and_keeps_drafts(self):
        import hashlib
        import tenant_guides
        old = '<p>文字版</p>'
        digests = {}
        for page in self.doc['pages']:
            page['body'] = old
            digests[page['slug']] = hashlib.sha256((page['title'] + '\n' + old).encode()).hexdigest()
        self.doc['pages'][0]['body'] = '<p>自编版</p>'
        self.doc['drafts'] = [dict(self.doc['pages'][1], body='<p>待审</p>')]
        self.doc['pages'][2]['date'] = '2026-12-20'
        with closing(portal.connect(self.a)) as db, db:
            db.execute('DELETE FROM media')
            db.execute('UPDATE content SET doc=?', (portal.pack(self.doc),))
            db.execute('PRAGMA user_version=3')
        with patch.dict(tenant_guides.ILLUSTRATED_V3, digests):
            v, doc = self.state()
        self.assertEqual(v, self.version + 1)
        self.assertEqual(self.state(), (v, doc))
        self.assertEqual(doc['pages'][:3], self.doc['pages'][:3])
        self.assertEqual(doc['drafts'], self.doc['drafts'])
        self.assertEqual(doc['pages'][3:], portal.seed()['pages'][3:])
        with closing(portal.connect(self.a)) as db:
            self.assertEqual(set(portal.media_keys(db)), portal.references(doc['pages']))

    def test_monitor_shortcut_and_v4_update(self):
        import hashlib
        import tenant_guides
        monitor = next(p for p in self.doc['pages'] if p['slug'] == 'monitor')
        target = monitor.copy()
        new_images = portal.references([monitor]) - portal.references(
            [p for p in self.doc['pages'] if p != monitor])
        monitor['body'] = '<p>老版巡检教程</p>'
        digest = hashlib.sha256((monitor['title'] + '\n' + monitor['body']).encode()).hexdigest()
        self.doc.update(contact='保留原联系方式', prices={'0': '现价'})
        self.doc['pages'][0]['title'] = '我的教程'
        self.doc['drafts'] = [dict(self.doc['pages'][0], body='<p>保留草稿</p>')]
        with closing(portal.connect(self.a)) as db, db:
            db.executemany('DELETE FROM media WHERE key=?', [(k,) for k in new_images])
            db.execute('UPDATE content SET doc=?', (portal.pack(self.doc),))
            db.execute('PRAGMA user_version=4')
        with patch.dict(tenant_guides.ILLUSTRATED_V4, monitor=digest):
            v, doc = self.state()
        monitor.update(target)
        self.assertEqual((v, doc), (self.version + 1, self.doc))
        self.assertEqual(self.state(), (v, doc))
        self.assertIn('限速面板 · 监控 RSS 任务', self.home())
        html = self.pub.get('/docs/monitor').get_data(as_text=True)
        for phrase in ('VPS1000 G12', '过去 24 小时', 'RS1000 G9.5', '仅监控', '修改选择',
                       '保存选择', '未受保护的种子和文件会被删除', '不托管', '恢复正常'):
            self.assertIn(phrase, html)
        self.assertGreaterEqual(len(new_images), 6)
        for key in new_images:
            self.assertEqual(self.pub.get('/docs/media/' + key).mimetype, 'image/webp')
        self.version = v
        self.doc['pages'].remove(monitor)
        self.save()
        self.assertNotIn('限速面板 · 监控 RSS 任务', self.home())
        self.assertEqual(self.pub.get('/docs/monitor').status_code, 404)

    def test_monitor_v5_real_screenshots(self):
        import hashlib
        import tenant_guides
        monitor = next(p for p in self.doc['pages'] if p['slug'] == 'monitor')
        expected = monitor.copy()
        keys = {tenant_guides.picture_key(name) for name in
                ('rsschoose', 'rsschosen', 'categoryguard', 'observe')}
        old_key = tenant_guides.picture_key('rsslist')
        monitor['body'] = f'<img data-img="{old_key}" data-size="100" alt="旧版">'
        digest = hashlib.sha256((monitor['title'] + '\n' + monitor['body']).encode()).hexdigest()
        with closing(portal.connect(self.a)) as db, db:
            db.executemany('DELETE FROM media WHERE key=?', [(key,) for key in keys])
            db.execute('INSERT INTO media VALUES(?,?)', (old_key, b'legacy'))
            db.execute('UPDATE content SET doc=?', (portal.pack(self.doc),))
            db.execute('PRAGMA user_version=5')
        with patch.dict(tenant_guides.ILLUSTRATED_V5, monitor=digest):
            self.doc['drafts'] = [dict(monitor, body='<p>编辑中</p>')]
            self.assertFalse(tenant_guides.upgrade_articles(self.doc, 5))
            self.doc['drafts'] = []
            v, doc = self.state()
        monitor.update(expected)
        self.assertEqual((v, doc), (self.version + 1, self.doc))
        self.assertEqual(self.state(), (v, doc))
        html = self.pub.get('/docs/monitor').get_data(as_text=True)
        for phrase in ('43.海胆', '01.馒头(需开V)', '只是输入提示', '10 KB/s'):
            self.assertIn(phrase, html)
        self.assertNotIn(old_key, html)
        self.assertNotIn('电影 · 自动订阅', html)
        for key in keys:
            self.assertIn(key, html)
            self.assertEqual(self.pub.get('/docs/media/' + key).mimetype, 'image/webp')

    def test_monitor_v6_flowchart_upgrade(self):
        import hashlib
        import tenant_guides
        key = tenant_guides.picture_key('monitorflow')
        monitor = next(p for p in self.doc['pages'] if p['slug'] == 'monitor')
        monitor['body'] = '<p>旧版限速教程</p>'
        digest = hashlib.sha256((monitor['title'] + '\n' + monitor['body']).encode()).hexdigest()
        with closing(portal.connect(self.a)) as db, db:
            db.execute('DELETE FROM media WHERE key=?', (key,))
            db.execute('UPDATE content SET doc=?', (portal.pack(self.doc),))
            db.execute('PRAGMA user_version=6')
        with patch.dict(tenant_guides.ILLUSTRATED_V6, monitor=digest):
            v, doc = self.state()
        self.assertEqual(v, self.version + 1)
        self.assertEqual(self.state(), (v, doc))
        html = self.pub.get('/docs/monitor').get_data(as_text=True)
        url = '/docs/media/' + key
        self.assertEqual(html.count(url), 1)
        self.assertLess(html.index('恢复时间由 Netcup 决定'), html.index(url))
        self.assertLess(html.index(url), html.index('登录，先保持'))
        with Image.open(io.BytesIO(self.pub.get(url).data)) as img:
            self.assertEqual(img.format, 'WEBP')
            img.verify()

    def test_upgrade_preserves_user_work(self):
        import hashlib
        import tenant_guides
        pages = self.doc['pages']
        for item in pages:
            item.update(title='旧版', body='<p>初版</p>')
        old = hashlib.sha256('旧版\n<p>初版</p>'.encode()).hexdigest()
        pages[0]['cat'] = 2
        pages[1]['title'] = '管理员改名'
        pages[2]['body'] = '<p>自编内容</p>'
        pages[3]['date'] = '2026-12-20'
        self.doc['drafts'] = [dict(pages[4], body='<p>未发布</p>')]
        self.doc.update(contact='contact', prices={'0': '月租'}, sites=self.doc['sites'][:1])
        wanted = [p['slug'] for p in pages[:5]]
        del pages[5:]
        key = self.upload()
        with closing(portal.connect(self.a)) as db, db:
            db.execute('UPDATE content SET doc=? WHERE id=1', (portal.pack(self.doc),))
            db.execute('PRAGMA user_version=0')
        with patch.dict(tenant_guides.ORIGINAL, {s: old for s in wanted}):
            version, updated = self.state()
            self.assertEqual(version, self.version + 1)
            self.assertEqual(self.state(), (version, updated))
            self.assertEqual([p['slug'] for p in updated['pages']], wanted)
            self.assertIn('[[VT演练]]', updated['pages'][0]['body'])
            self.assertEqual(updated['pages'][0]['cat'], 2)
            self.assertEqual(updated['pages'][1:], pages[1:])
            for k in ('drafts', 'contact', 'prices', 'sites', 'cats'):
                self.assertEqual(updated[k], self.doc[k])
            self.assertEqual(self.c.get('/tutorials/media/' + key).status_code, 200)
            self.save(409)

    def test_two_box_upgrade_from_illustrated_release(self):
        import hashlib
        import tenant_guides
        self.doc['cats'][2] = '馒头与多机分配'
        self.doc['cats'].insert(3, '保种与转种')
        for p in self.doc['pages']:
            if p['cat'] >= 3:
                p['cat'] += 1
        balance = next(p for p in self.doc['pages'] if p['slug'] == 'balance')
        balance.update(title='旧标题', body='<p>旧教程</p>')
        for slug in tenant_guides.RETIRED:
            self.doc['pages'].append(dict(balance, slug=slug, cat=2 if slug in ('mt', 'credit') else 3))
        self.doc['drafts'].append(dict(balance, slug='mine', cat=5))
        self.doc.update(prices={'7': '月付'}, contact='原联系方式')
        self.doc['sites'][0][-1] = '自定义站规'
        with closing(portal.connect(self.a)) as db, db:
            db.execute('UPDATE content SET doc=?', (portal.pack(self.doc),))
            db.execute('PRAGMA user_version=2')
        digest = hashlib.sha256('旧标题\n<p>旧教程</p>'.encode()).hexdigest()
        with patch.dict(tenant_guides.PREVIOUS, dict.fromkeys(tenant_guides.PREVIOUS, digest)):
            version, doc = self.state()
        self.assertEqual(version, self.version + 1)
        self.assertEqual(self.state(), (version, doc))
        self.assertEqual(doc['pages'], portal.seed()['pages'])
        self.assertEqual(doc['cats'], portal.seed()['cats'])
        self.assertEqual(doc['drafts'], [dict(balance, slug='mine', cat=4)])
        for k in ('prices', 'contact', 'sites'):
            self.assertEqual(doc[k], self.doc[k])
        for slug in tenant_guides.RETIRED:
            self.assertEqual(self.pub.get('/docs/' + slug).status_code, 404)
        html = self.pub.get('/docs/balance').get_data(as_text=True)
        self.assertEqual(html.count('<h2>方式'), 2)
        self.assertIn('在 B 的 qB 关闭自动删种', html)
        self.assertNotIn('保种与转种', html)
        self.save(409)

    def test_editorial_exceptions_and_site_labels(self):
        import tenant_guides
        self.doc['cats'].append('保种与转种')
        self.doc['pages'].append(dict(slug='hr', cat=5, body='<p>自编保种资料</p>', title='自编', date=''))
        self.doc['drafts'].append(dict(self.doc['pages'][-1], slug='cross-seed'))
        self.assertFalse(tenant_guides.upgrade_articles(self.doc))
        self.assertEqual(self.doc['cats'][-1], '保种与转种')
        self.assertEqual(set(portal.SITE_NAMES), {r[0] for r in self.doc['sites']})
        html = self.home()
        for key, (cn, _) in portal.SITE_NAMES.items():
            self.assertIn(key + '<small>' + cn + '</small>', html)
        self.doc['sites'][0][0] = '我的自定义站点'
        self.save()
        self.assertIn('<span>我的自定义站点</span>', self.home())
        self.assertNotIn('MT<small>馒头</small>', self.home())

    def test_reservations_one_card_per_group(self):
        g = dict(group_id=7, group_name='RS1000', group_description='德国机房',
                 group_description_html='德国机房', count=8, timeline=[
                     dict(start_label='1月2号', end_label='2月2号', count=7),
                     dict(start_label='1月18号', end_label='2月18号', count=1)])
        with patch.object(self.a, 'build_public_inventory_group_cards', return_value=([], [g])):
            html = self.home()
        self.assertEqual(html.count('data-group="7"'), 1)
        self.assertEqual(html.count('德国机房'), 1)
        self.assertIn('8 台可预订', html)
        self.assertIn('1月2号 至 2月2号', html)
        self.assertIn('1月18号 至 2月18号', html)
        self.assertIn('>7 台</b>', html)
        self.assertIn('>1 台</b>', html)
