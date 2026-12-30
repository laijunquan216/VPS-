"""Offline form and inline JS checks. Set NC_BROWSER_TEST=1 for Playwright layouts."""
from pathlib import Path
import shutil
import sys
import unittest
from urllib.parse import urlsplit

import os
import subprocess
from html.parser import HTMLParser

PAGES = ('','/console','/assistant','/memory','/orders','/ydisks','/ops','/renewals','/settings','/settings?tab=ai','/knowledge','/knowledge?tab=preview',
         '/knowledge?tab=research','/knowledge?tab=bench','/knowledge?tab=results','/knowledge?tab=case')
CASES = [('success','未重复发卡'),('failure','模拟邮件失败'),('price','已拦截')]


class Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.posts = []
        self.scripts = []
        self.script = False
        self.post = None

    def handle_starttag(self, tag, attrs):
        data = dict(attrs)
        if tag == 'form' and data.get('method','').lower() == 'post':
            self.post = {}
            self.posts.append(self.post)
        if self.post is not None and data.get('name'):
            self.post[data['name']] = data.get('value','')
        if tag == 'script' and 'src' not in data and data.get('type','text/javascript') == 'text/javascript':
            self.script = True
            self.scripts.append('')

    def handle_endtag(self, tag):
        if tag == 'form':
            self.post = None
        if tag == 'script':
            self.script = False

    def handle_data(self, data):
        if self.script:
            self.scripts[-1] += data

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root), str(root / 'tests')]
from test_nc_ydisks import YdisksFixture


class SalesUI(YdisksFixture, unittest.TestCase):
    def test_forms(self):
        self.queue()
        scripts = set()
        for suffix in PAGES:
            url = '/sales' + suffix
            self.assertEqual(self.a.public_app.test_client().get(url).status_code,404)
            self.assertEqual(self.a.app.test_client().get(url).status_code,302)
            page = self.client.get(url)
            self.assertEqual(page.status_code,200)
            forms = Forms()
            forms.feed(page.get_data(as_text=True))
            scripts.update(forms.scripts)
            for form in forms.posts:
                self.assertEqual(form.get('_csrf'),self.token,url)
            if suffix == '/console':
                sim, = [p for p in forms.posts if p.get('action')=='simulate']
                for case, text in CASES:
                    result = self.client.post(url,data=dict(sim,scenario=case))
                    self.assertIn(text,result.get_data(as_text=True))
        self.assertTrue(scripts)
        for script in scripts:
            subprocess.run(['node','--check'],input=script,text=True,check=True)
        self.send.assert_not_called()
        print(f'{len(PAGES)} 个后台页面，{len(scripts)} 段内联脚本，{len(CASES)} 种模拟表单')

    @unittest.skipUnless(os.environ.get('NC_BROWSER_TEST') == '1','需本地 Chromium 与 Playwright')
    def test_admin(self):
        from playwright.sync_api import sync_playwright
        self.queue()
        errors = []
        def intercept(route):
            req = route.request
            url = urlsplit(req.url)
            if url.netloc != 'panel.test':
                return route.abort()
            response = self.client.open(url.path, query_string=url.query, method=req.method,
                                        data=req.post_data_buffer, content_type=req.headers.get('content-type'))
            try:
                if response.status_code >= 400 and req.resource_type == 'document':
                    errors.append((url.path, response.status_code))
                route.fulfill(status=response.status_code, content_type=response.content_type,
                              body=response.get_data())
            finally:
                response.close()
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=shutil.which('chromium'),
                                         args=['--disable-background-networking'])
            page = browser.new_page(service_workers='block')
            page.route('**/*', intercept)
            page.on('pageerror', lambda e: errors.append(str(e)))
            page.set_default_timeout(5000)
            for width in (390, 1440):
                page.set_viewport_size(dict(width=width, height=900))
                for suffix in PAGES:
                    url = 'http://panel.test/sales' + suffix
                    page.goto(url)
                    self.assertIn('销售', page.locator('body').text_content())
                    overflow = page.evaluate('document.documentElement.scrollWidth - innerWidth')
                    if overflow > 1:
                        errors.append((suffix, width, overflow, page.evaluate(
                            """[...document.querySelectorAll('main *')].filter(e=>
                            e.getBoundingClientRect().right>innerWidth+1).slice(0,5).map(e=>e.tagName+'.'+e.className)""")))
                    if suffix == '/console':
                        for scenario, text in CASES:
                            page.select_option('select[name=scenario]', scenario)
                            with page.expect_navigation():
                                page.click('button[value=simulate]')
                            self.assertIn(text, page.locator('body').inner_text())
            browser.close()
        self.send.assert_not_called()
        self.assertFalse(errors, errors)


if __name__ == '__main__':
    unittest.main()
