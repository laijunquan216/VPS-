"""Separate Flask surfaces and storage for tenant documentation."""
import io
import json
import os
import re
import secrets
import sqlite3
import tempfile
import zipfile
from contextlib import closing, contextmanager
from datetime import datetime
from html import escape
from html.parser import HTMLParser
from urllib.parse import urlsplit

from flask import abort, jsonify, render_template, request, send_file, url_for
from markupsafe import Markup

import nc_sales
from tenant_guides import guide_pictures, seed, upgrade_articles

IMAGE = re.compile(r'[a-f0-9]{32}')
SLUG = re.compile(r'[a-z0-9][a-z0-9-]{0,63}')
GUIDE_VERSION = 7
MAX_IMAGE = 10 * 1024 ** 2
MAX_TEXT = 4 * 1024 ** 2
COLUMNS = ['站点', '黑白盒', '盒子上传限制', '单种参考 MB/s', '上传下载量关系', '超速处理',
           'RSS 参考间隔（分钟）', 'VT 抓免', 'G 管收益/天（原表口径）', '发种要求', '发种限制',
           'VIP 待遇', 'VIP 历史价格', 'HR 要求', '备注']


# Display labels and searchable aliases only. Keep the 15-column editorial
# records and backups intact, including manually renamed or unknown sites.
SITE_NAMES = {
    'MT': ('馒头', 'M-Team MTeam'),
    'OB': ('我堡', 'OurBits'),
    'PTER': ('猫站', 'PTerClub'),
    '不可说': ('春天', 'SSD CMCT HDCMCT'),
    'HDC': ('瓷器', 'HDChina'),
    'TTG': ('套套哥', 'ToTheGlory 听听歌'),
    'AUD': ('观众', 'Audiences'),
    'FRD': ('朋友', 'KeepFRDS 月月'),
    'CHD': ('彩虹岛', 'CHDBits'),
    'HDS': ('天空', 'HDSky'),
    'HDH': ('家园', 'HDHome'),
    'HH': ('憨憨', 'HHanClub HHClub'),
    'U2': ('幼儿园', '动漫花园 U2分享园'),
    'OPC': ('皇后', 'OpenCD'),
    'TJU': ('北洋园', 'TJUPT 北洋'),
    'HDD': ('高清杜比', 'HDDolby UHDDolby'),
    'RL': ('红叶', 'RedLeaves'),
    'HDA': ('高清视界', 'HDArea'),
    'LM': ('柠檬', 'LemonHD'),
    'ZQ': ('朱雀', 'Zhuque'),
    'AGSV': ('末日种子库', 'AGSVPT'),
    'BTS': ('比特校园', 'BTSchool 学校'),
    'TCCF': ('他吹吹风', 'TorrentCCF ET8 听吹吹风'),
    'UB': ('优比特', 'UBits 你堡'),
    'FROG': ('青蛙', 'Qingwa'),
}


def check(ok, message="内容格式不正确"):
    if not ok:
        raise ValueError(message)


def string(value, size, required=False):
    check(isinstance(value, str) and len(value) <= size and '\0' not in value, f"字段无效或超过 {size} 字")
    value = value.strip()
    check(not required or value, "名称或标题不能为空")
    return value


def url(value):
    value = string(value, 500)
    if value:
        u = urlsplit(value)
        check(u.scheme in ('http', 'https') and u.hostname and not u.username and
              not re.search(r'[\s\\\x00-\x1f]', value), "请使用完整的 HTTP 或 HTTPS 地址")
        _ = u.port
    return value


class ArticleHTML(HTMLParser):
    """Rebuild a minimal fragment. Never persist arbitrary attributes or external images."""
    tags = {'p', 'div', 'span', 'b', 'strong', 'em', 'i', 'u', 'ol', 'ul', 'li', 'pre',
            'blockquote', 'h2', 'h3', 'code', 'a', 's', 'table', 'tbody', 'tr', 'td', 'th'}

    def __init__(self, images, endpoint=None):
        super().__init__()
        self.images = images
        self.endpoint = endpoint
        self.parts = []
        self.stack = []

    def handle_data(self, data):
        self.parts.append(escape(data, quote=False))

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if tag == 'img':
            key = attrs.get('data-img')
            check(key in self.images, "配图不存在，请重新上传")
            width = attrs.get('data-size') or '100'
            check(width in ('50', '75', '100'))
            alt = escape(string(attrs.get('alt') or '', 150))
            src = f' src="{url_for(self.endpoint, key=key)}"' if self.endpoint else ''
            self.parts.append(f'<img data-img="{key}" data-size="{width}" alt="{alt}"{src}>')
        elif tag in ('br', 'hr'):
            self.parts.append(f'<{tag}>')
        elif tag in self.tags:
            check(len(self.stack) < 60, "正文嵌套过深")
            extra = ''
            if tag == 'a' and attrs.get('href'):
                extra = f' href="{escape(url(attrs["href"]))}" rel="noopener noreferrer" target="_blank"'
            self.parts.append(f'<{tag}{extra}>')
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag in self.stack:
            while self.stack:
                t = self.stack.pop()
                self.parts.append(f'</{t}>')
                if tag == t:
                    break

    def clean(self, body):
        try:
            self.feed(body)
            self.close()
        except AssertionError as exc:
            raise ValueError("正文含无效标签") from exc
        return ''.join(self.parts + [f'</{t}>' for t in reversed(self.stack)])


def references(items):
    return {k for p in items for k in re.findall(r'<img data-img="([0-9a-f]{32})"', p['body'])}


def validate(data, images):
    check(isinstance(data, dict))
    check(all(isinstance(data[k], list) for k in ("cats", "sites", "pages", "drafts")))
    cats = [string(c, 45, True) for c in data['cats']]
    check(0 < len(cats) <= 100 and len(set(cats)) == len(cats), "请保留分类且名称不能重复")
    out = dict(cats=cats, contact=string(data['contact'], 300), link=url(data['link']),
               url=url(data['url']).rstrip('/'), note=string(data['note'], 1000),
               intro=string(data['intro'], 200), prices={}, sites=[])
    check(not out['url'] or not re.search(r'[?#]', out['url']), "公开库存地址不能包含查询参数或锚点")
    for key, value in data['prices'].items():
        check(key.isdigit() and len(key) < 20)
        out['prices'][key] = string(value, 60)
    for row in data['sites']:
        check(isinstance(row, list) and len(row) == len(COLUMNS))
        out['sites'].append([string(v, 600, i == 0) for i, v in enumerate(row)])
    check(len({r[0].casefold() for r in out['sites']}) == len(out['sites']), "站点名重复")
    for kind in ('pages', 'drafts'):
        out[kind] = []
        seen = set()
        for p in data[kind]:
            key = p['slug']
            check(SLUG.fullmatch(key) and key not in seen, "文章地址无效或重复")
            seen.add(key)
            check(type(p['cat']) is int and 0 <= p['cat'] < len(cats), "请选择文章分类")
            body = ArticleHTML(images).clean(string(p['body'], 150000))
            if kind == 'pages':
                check(re.sub('<[^>]+>', '', body).strip() or '<img ' in body, "请填写正文")
            out[kind].append(dict(slug=key, title=string(p['title'], 100, kind == 'pages'),
                                  cat=p['cat'], date=string(p['date'], 10), body=body))
    return out


@contextmanager
def backup_stream(upload):
    # On Python 3.9/3.10 Werkzeug's SpooledTemporaryFile lacks seekable(),
    # which ZipFile needs when reading entries. Stream to disk, not RAM.
    if hasattr(upload.stream, 'seekable'):
        yield upload.stream
    else:
        with tempfile.TemporaryFile() as buf:
            upload.save(buf)
            buf.seek(0)
            yield buf


def check_static_png(raw):
    # Bound PNG metadata and reject animated chunks before older decoders load them.
    if not raw.startswith(b'\x89PNG\r\n\x1a\n'):
        return
    pos = 8
    while pos + 12 <= len(raw):
        size = int.from_bytes(raw[pos:pos + 4], 'big')
        kind = raw[pos + 4:pos + 8]
        check(kind not in (b'acTL', b'fcTL', b'fdAT'), "仅支持静态 PNG 图片")
        check(kind != b'eXIf' or size <= 65535, "PNG 元数据过大，请先导出为普通截图")
        pos += size + 12
        check(pos <= len(raw), "PNG 文件不完整")
        if kind == b'IEND':
            return


def encode_image(raw):
    from PIL import Image, ImageOps
    check(len(raw) <= MAX_IMAGE, "单张图片不能超过 10 MB")
    check_static_png(raw)
    try:
        with Image.open(io.BytesIO(raw), formats=['PNG', 'JPEG', 'WEBP']) as img:
            check(img.width * img.height <= 24000000 and not getattr(img, 'is_animated', False))
            image = ImageOps.exif_transpose(img).convert('RGBA' if img.has_transparency_data else 'RGB')
            image.thumbnail((3000, 3000))
            image.info.clear()
            buf = io.BytesIO()
            image.save(buf, 'WEBP', quality=92)
            check(buf.tell() <= MAX_IMAGE)
            return buf.getvalue()
    except (Image.DecompressionBombError, OSError, SyntaxError, ValueError) as exc:
        raise ValueError("请使用有效的静态 JPG、PNG、WebP 图片，最多 2400 万像素") from exc


def pack(data):
    value = json.dumps(data, ensure_ascii=False)
    check(len(value.encode()) <= MAX_TEXT, "文章总量超过 4 MB，请精简后重试（不计图片）")
    return value


def add_pictures(db, doc):
    missing = references(doc['pages']).difference(media_keys(db))
    db.executemany('INSERT INTO media VALUES(?,?)', guide_pictures(missing))


def connect(panel):
    # Isolate image writes and editorial transactions from tasks, traffic and credential backups.
    path = os.fspath(panel.DB_PATH) + '.guides'
    db = sqlite3.connect(path, timeout=5)
    try:
        if db.execute('PRAGMA user_version').fetchone()[0] < GUIDE_VERSION:
            os.chmod(path, 0o600)
            with db:
                db.execute('BEGIN IMMEDIATE')
                db.execute('CREATE TABLE IF NOT EXISTS media(key TEXT PRIMARY KEY, body BLOB NOT NULL)')
                db.execute('CREATE TABLE IF NOT EXISTS content(id INTEGER PRIMARY KEY, version INTEGER, doc TEXT)')
                # Another request may already have migrated this DB while we waited.
                version = db.execute('PRAGMA user_version').fetchone()[0]
                if version < GUIDE_VERSION:
                    if db.execute('SELECT 1 FROM content WHERE id=1').fetchone():
                        _, doc = read(db)
                        if upgrade_articles(doc, version):
                            # An existing custom collection may already be near the editor limit.
                            updated = json.dumps(doc, ensure_ascii=False)
                            if len(updated.encode()) <= MAX_TEXT:
                                add_pictures(db, doc)
                                db.execute('UPDATE content SET version=version+1, doc=? WHERE id=1', (updated,))
                            else:
                                panel.app.logger.warning('教程库容量不足，保留原有文章')
                    else:
                        doc = seed()
                        add_pictures(db, doc)
                        db.execute('INSERT INTO content VALUES(1,1,?)', (pack(validate(doc, set(media_keys(db)))),))
                    db.execute(f'PRAGMA user_version={GUIDE_VERSION}')
        return db
    except Exception:
        db.close()
        raise


def read(db):
    row = db.execute('SELECT version,doc FROM content WHERE id=1').fetchone()
    check(row is not None, "缺少教程记录")
    version, doc = row
    return version, json.loads(doc)


def media_keys(db):
    return [r[0] for r in db.execute('SELECT key FROM media ORDER BY rowid DESC')]


def snapshot(panel):
    with closing(connect(panel)) as db:
        return read(db)[1]


def delivery_links(panel):
    try:
        data = snapshot(panel)
        root = data['url']
        if root:
            links = {'教程地址': root + '#docs'}
            if data['sites']:
                links['PT速查地址'] = root + '#pt'
            for key, slug in [('VT教程地址', 'vertex'), ('限速教程地址', 'monitor')]:
                if any(p['slug'] == slug for p in data['pages']):
                    links[key] = root.removesuffix('/inventory') + '/docs/' + slug
            return links
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError):
        panel.app.logger.exception('教程链接暂不可用')
    return {}


def public_data(panel):
    try:
        data = snapshot(panel)
        check(all(k in data for k in ('cats', 'pages', 'prices', 'sites', 'contact', 'link', 'intro', 'note')))
        data.pop('drafts')
        data.pop('url')
        return data
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError):
        panel.app.logger.exception('教程不可用，继续展示库存')
        return dict(cats=[], pages=[], prices={}, sites=[], contact='', link='', intro='', note='')


def install(panel):
    admin, public = panel.app, panel.public_app
    nc_sales.install(panel, SITE_NAMES)
    public.jinja_env.globals['site_names'] = SITE_NAMES

    @admin.get('/tutorials')
    def tutorials():
        with closing(connect(panel)) as db:
            db.execute("BEGIN")
            version, doc = read(db)
            keys = media_keys(db)
        groups = [(0, '未分组')] + [(g['id'], g['name']) for g in panel.list_server_groups()]
        return render_template('tutorials.html', doc=doc, version=version, media=keys,
                               groups=groups, columns=COLUMNS, site_names=SITE_NAMES)

    @admin.post('/tutorials/save')
    def tutorial_save():
        if not request.content_length or request.content_length > 2 * MAX_TEXT:
            return jsonify(error='内容过大'), 413
        try:
            body = request.get_json()
            with closing(connect(panel)) as db, db:
                db.execute('BEGIN IMMEDIATE')
                version, old = read(db)
                if body['version'] != version:
                    return jsonify(error='内容已在其他窗口修改，请复制正在编辑的内容并刷新'), 409
                data = validate(body['doc'], set(media_keys(db)))
                today = datetime.now(panel.TIMEZONE).strftime('%Y-%m-%d')
                for kind in ('pages', 'drafts'):
                    prev = {p['slug']: p for p in old[kind]}
                    for item in data[kind]:
                        if item != prev.get(item['slug']):
                            item['date'] = today
                db.execute('UPDATE content SET version=version+1,doc=? WHERE id=1', (pack(data),))
            return jsonify(version=version + 1, doc=data)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
            return jsonify(error=str(exc) if isinstance(exc, ValueError) else "请检查文章格式"), 400

    @admin.post('/tutorials/upload')
    def tutorial_upload():
        if not request.content_length or request.content_length > MAX_IMAGE + 65536:
            return jsonify(error="单张图片不能超过 10 MB"), 413
        try:
            image = encode_image(request.files['image'].read(MAX_IMAGE + 1))
        except (KeyError, ValueError) as exc:
            return jsonify(error=str(exc)), 400
        key = secrets.token_hex(16)
        with closing(connect(panel)) as db, db:
            db.execute('INSERT INTO media VALUES(?,?)', (key, image))
        return jsonify(key=key)

    @admin.post('/tutorials/remove/<key>')
    def tutorial_remove(key):
        with closing(connect(panel)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            doc = read(db)[1]
            if key in references(doc['pages'] + doc['drafts']):
                return jsonify(error='该图片仍在使用，无法删除'), 409
            db.execute('DELETE FROM media WHERE key=?', (key,))
        return jsonify(ok=True)

    def picture(key, published):
        if not IMAGE.fullmatch(key):
            abort(404)
        with closing(connect(panel)) as db:
            db.execute("BEGIN")
            if published and key not in references(read(db)[1]['pages']):
                abort(404)
            row = db.execute('SELECT body FROM media WHERE key=?', (key,)).fetchone()
        if not row:
            abort(404)
        return panel.Response(row[0], mimetype='image/webp',
                              headers={'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff'})

    @admin.get('/tutorials/media/<key>')
    def tutorial_image(key):
        return picture(key, False)

    @public.get('/docs/media/<key>')
    def guide_image(key):
        return picture(key, True)

    @public.after_request
    def tenant_headers(response):
        if response.mimetype == 'text/html':
            response.headers['Cache-Control'] = 'no-store'
            response.headers['X-Content-Type-Options'] = 'nosniff'
        return response

    @public.get('/docs')
    def docs_root():
        return panel.redirect(url_for('public_stock_page') + '#docs')

    @public.get('/docs/<slug>')
    def guide(slug):
        data = public_data(panel)
        items = sorted(data['pages'], key=lambda p: p['cat'])
        for index, item in enumerate(items):
            if item['slug'] == slug:
                html = ArticleHTML(references([item]), 'guide_image').clean(item['body'])
                marker, after = '', ''
                if slug == 'vertex':
                    html, marker, after = html.partition('<p>[[VT演练]]</p>')
                return render_template('guide.html', title=item['title'], info=data,
                                       practice=bool(marker), after_practice=Markup(after),
                                       article=item, body=Markup(html), columns=COLUMNS,
                                       prev=items[index-1] if index else None,
                                       following=items[index+1] if index+1 < len(items) else None)
        abort(404)

    @admin.get('/tutorials/backup')
    def tutorial_backup():
        buf = tempfile.SpooledTemporaryFile(max_size=4194304)
        with closing(connect(panel)) as db, zipfile.ZipFile(buf, 'w') as archive:
            db.execute("BEGIN")
            archive.writestr("guides.json", pack(read(db)[1]))
            for key, body in db.execute('SELECT key,body FROM media'):
                archive.writestr(key + '.webp', body)
        buf.seek(0)
        response = send_file(buf, as_attachment=True, download_name='netcup-guides.zip',
                             mimetype='application/zip')
        response.headers['Cache-Control'] = 'no-store'
        return response

    @admin.post('/tutorials/restore')
    def tutorial_restore():
        try:
            with backup_stream(request.files['archive']) as stream, zipfile.ZipFile(stream) as archive, \
                    closing(connect(panel)) as db, db:
                manifest = archive.getinfo('guides.json')
                check(manifest.file_size <= MAX_TEXT)
                check(all(x.compress_type == zipfile.ZIP_STORED for x in archive.infolist()))
                data = json.loads(archive.read(manifest))
                db.execute('BEGIN IMMEDIATE')
                if read(db)[0] != int(request.form['version']):
                    return jsonify(error='内容已变化，请刷新后重试'), 409
                db.execute('DELETE FROM media')
                for entry in archive.infolist():
                    if entry is manifest:
                        continue
                    key = entry.filename.removesuffix('.webp')
                    check(IMAGE.fullmatch(key) and entry.file_size <= MAX_IMAGE)
                    blob = encode_image(archive.read(entry))
                    db.execute('INSERT INTO media VALUES(?,?)', (key, blob))
                data = validate(data, set(media_keys(db)))
                db.execute('UPDATE content SET version=version+1,doc=? WHERE id=1', (pack(data),))
            return jsonify(ok=True)
        except (KeyError, ValueError, TypeError, AttributeError, RuntimeError, RecursionError,
                zipfile.BadZipFile, sqlite3.IntegrityError):
            return jsonify(error='无效的教程备份，未覆盖原内容'), 400
