"""Read-only inventory and support lookups. No order processing, delivery or customer messaging."""
from contextlib import closing
from datetime import datetime, timedelta
from html import unescape
import json
from pathlib import Path
import re
import sqlite3

from flask import Blueprint, abort, jsonify, render_template, request
import nc_support as support
from tenant_guides import seed


def readonly(path):
    db = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True, timeout=2)
    db.row_factory = sqlite3.Row
    return closing(db)


def knowledge(panel):
    # Do not run the portal's seed/upgrade writes from this view.
    path = Path(str(panel.DB_PATH) + '.guides')
    if path.exists():
        with readonly(path) as db:
            doc = json.loads(db.execute('SELECT doc FROM content WHERE id=1').fetchone()[0])
    else:
        doc = seed()
    return {key: doc[key] for key in ('prices', 'sites', 'pages', 'url')}


def inventory(panel, now, prices):
    # No SELECT * or credential decryption. Held rows only contribute to a count.
    with readonly(panel.DB_PATH) as db:
        rows = db.execute("""
            SELECT coalesce(g.id,0) AS gid, coalesce(nullif(trim(g.name),''),'未分组') AS model,
                   s.reset_day,s.reset_hour,s.reset_minute,s.is_rented,s.is_renewed,s.renew_until_date,
                   (s.next_rent_status IN ('reserved','confirmed') OR trim(s.reserved_renter_name)<>'' OR trim(s.reserved_renter_email)<>''
                    OR (s.pending_delivery_at<>'' AND s.pending_delivery_done=0)
                    OR EXISTS (SELECT 1 FROM task_queue q WHERE q.server_id=s.id
                               AND q.status IN ('queued','running','retrying'))
                    OR EXISTS (SELECT 1 FROM monitor_tasks m WHERE m.server_id=s.id
                               AND m.status IN ('queued','running','retrying'))) AS held
              FROM servers s LEFT JOIN server_groups g ON g.id=s.server_group_id
              ORDER BY g.sort_order, g.id
        """).fetchall()
    groups = {}
    totals = dict(stock=0, future=0, held=0)
    for row in rows:
        gid = row['gid']
        group = groups.setdefault(gid, dict(group_id=gid, model=row['model'], price=prices.get(str(gid), ''),
                                             stock={}, future={}))
        if row['held'] or row['is_renewed'] or panel.is_before_renew_until(row, now):
            totals['held'] += 1
            continue
        reset = panel.build_effective_reset_datetime(row, now)
        if row['is_rented']:
            kind = 'future'
            period = (reset, panel.build_server_reset_datetime(row, reset + timedelta(minutes=1)))
        else:
            kind, period = 'stock', (None, reset)
        slots = group[kind]
        slots[period] = slots.get(period, 0) + 1
        totals[kind] += 1
    for group in groups.values():
        group['slots'] = []
        for kind in ('stock', 'future'):
            labels = []
            for (start, end), count in sorted(group[kind].items()):
                label = f'{start:%Y-%m-%d %H:%M} 至 ' if start else '可用至 '
                labels.append((label + f'{end:%Y-%m-%d %H:%M}', count))
                group['slots'].append(dict(kind=kind, count=count,
                                           start=start.isoformat() if start else None, end=end.isoformat()))
            group[kind] = labels
    return list(groups.values()), totals


def stock_answer(question, groups, now):
    tokens = re.findall(r'(?<![a-z])(?:vps\s*\d*|rs\s*\d*|g\d+(?:\.\d+)?)', question)
    tokens = [re.sub(r'\s+', '', token) for token in tokens]
    if tokens:
        def matches(group):
            name = re.sub(r'\s+', '', group['model'].lower())
            return all(re.search(re.escape(t) + (r'(?!\d)' if t[-1].isdigit() else ''), name)
                       for t in tokens)
        groups = [g for g in groups if matches(g)]
    if not groups:
        return '人工核对', '库存还需要人工确认，请告诉我具体型号和想开始使用的日期。'
    day = re.search(r'(?:(\d{4})年)?(\d{1,2})月(\d{1,2})[号日]?', question)
    price_only = not day and re.search(r'多少钱|价格|报价', question) and not re.search(
        r'有货|库存|预[订定]|档期|现货|可用|几号', question)
    lines = [f'截至北京时间 {now:%Y-%m-%d %H:%M}']
    for g in groups:
        items = []
        for kind, title in [('stock', '现货'), ('future', '预订')]:
            slots = g[kind]
            if day:
                if kind == 'stock':
                    continue
                y, m, d = day.groups()
                date = f'-{int(m):02d}-{int(d):02d}'
                slots = [(s, n) for s, n in slots if s[4:10] == date and (not y or s[:4] == y)]
            if price_only:
                if kind == 'stock':
                    count = sum(n for _, n in slots)
                    items.append(f'现货 {count} 台' if count else '暂无现货')
                continue
            if slots:
                items.append(title + ' ' + '，'.join(f'{n} 台（{s}）' for s, n in slots[:3]))
                if len(slots) > 3:
                    items.append(f'另有 {len(slots)-3} 个{title}档期可查')
            elif kind == 'stock':
                items.append('暂无现货')
        if not items:
            items.append('未查到该日开始的预订档期')
        lines.append(g['model'] + ' · ' + (g['price'] or '价格待确认') + '\n' + '\n'.join(items))
    lines.append('档期和余量以确认时为准，咨询不会锁定库存。')
    return '面板库存', '\n'.join(lines)


TOPICS = {
    'schedule': '休眠', 'monitor': '限速面板|仅监控|监控\\s*rss|自动恢复|恢复高速|g12.*限速',
    'balance': '双机|(?:两台|多台).*(?:管理|分配|设置|配置|怎么配|分工|vt|qb)', 'limits': '单种限速', 'traffic': '双轨|入账',
    'rss-faq': '没进种|不进种|不下种', 'rules': '被拒|拒绝规则',
    'io': '没速度|0 b/s', 'rss': 'rss.*(复制|链接|地址|获取|生成)|怎么.*(获取|生成).*rss',
    'glossary': '分享率|什么是hr|free', 'handover': '登录不上|找不到下载器',
    'vertex': 'vertex|(?<![a-z0-9])vt(?![a-z0-9])|刷流教程|设置\\s*rss',
}


PRIVATE = re.compile(
    r'订单|发货|付款|支付|退款|售后|续租|续费|密码|密钥|邮箱|验证码|账号|账户|口令|密碼|账单|凭证|手机|电话|微信|身份证|'
    r'@|cookie|token|passkey|api[-_ ]?key|root|https?://|我的|我租|我买|我这台|我那台|到期提醒|'
    r'\d{7,}|(?:\d{1,3}\.){3}\d{1,3}|[a-z0-9_-]{16,}', re.I)
STOCK = re.compile(
    r'现货|现在的服务器|库存|有货|没货|还有吗|有机|有空|有两台|档期|预[订定]|多少钱|价格|报价|'
    r'能租|可用到|现在租|现在买|几号有|啥时候有|什么时候有|几台|多少台|怎么卖|有无货|租金|啥价|怎么收费|想租')
MANUAL = '人工核对'


def private(q):
    return PRIVATE.search(q) or (re.search(r'到期|几号重置|租期', q)
                                 and not re.search(r'现货|在售|现在租|现在买|现在的服务器', q))


def plain(value):
    return ' '.join(unescape(re.sub('<[^>]+>', '', value)).split())


def guide_answer(page, doc, section=0):
    blocks = re.split(r'<h2\b[^>]*>', page['body'], flags=re.I)
    block = blocks[section].split('</h2>', 1)[-1] if section else page['body']
    parts = re.findall(r'<(?:p|li|blockquote)\b[^>]*>(.*?)</(?:p|li|blockquote)>', block, re.S)
    excerpt = '\n'.join(plain(p) for p in parts[:2]) or plain(block)
    if len(excerpt) > 300:
        excerpt = excerpt[:300] + '…'
    link = doc['url'].removesuffix('/inventory') + '/docs/' + page['slug'] if doc['url'] else ''
    return '已发布教程', '\n'.join(filter(None, [excerpt, '详见《' + page['title'] + '》', link]))


def site_answer(q, doc, names):
    for row in doc['sites']:
        code = row[0]
        cn, aliases = names.get(code.upper(), ('', ''))
        if not any(re.search(r'(?<![a-z0-9])' + re.escape(a.lower()) + r'(?![a-z0-9])', q)
                   for a in [code, cn, *aliases.split()] if a):
            continue
        label = f'{code} {cn}'.strip()
        fields = [f'{title} {row[i]}' for i, title in [(2, '盒子上传限制'), (3, '单种参考（MB/s）'),
                  (6, 'RSS 间隔（分钟）'), (13, 'HR 要求')] if row[i].strip() not in ('', '/', '—')]
        return 'PT 站点速查 · 历史资料', (f'{label} 的历史参考记录如下。\n' + ('\n'.join(fields) or '暂无具体数值。') +
                '\n能否使用盒子还需核对站内最新规则、账号等级和备案要求。')


def norm(s):
    return re.sub(r'[\W_]+', '', s.casefold())


def catalog_for(q, faqs, pages):
    """Published FAQ and guide headings only. Answers and article bodies stay local."""
    query = norm(q)
    candidates = []
    for f in faqs:
        terms = [f['title'], *re.split(r'[,，、;\n；]', f['keywords'])]
        score = max((len(t) for t in map(norm, terms) if len(t) >= 2 and t in query), default=0)
        candidates.append((score, 'f' + str(f['id']), f['title'], f, None))
    for i, page in enumerate(pages):
        sections = re.findall(r'<h2\b[^>]*>(.*?)</h2>', page['body'], re.S | re.I)
        for section, heading in enumerate([page['title'], *sections]):
            topic = plain(heading)[:100]
            t = norm(topic)
            score = min(len(t), len(query)) if min(len(t), len(query)) >= 3 and (
                t in query or query in t) else 0
            label = page['title'] + ' / ' + topic if section else topic
            candidates.append((score, f'g{i}.{section}', label, page, section))
    # Stable ranking also gives the model relevant titles on large customized sites.
    pairs = {query[i:i+2] for i in range(len(query)-1)}

    def rank(entry):
        title = norm(entry[2])
        return entry[0], sum(1 for i in range(len(title)-1) if title[i:i+2] in pairs)
    return sorted(candidates, key=rank, reverse=True)


def answer(panel, text, groups, doc, names, now, cfg, allow_ai=True, knowledge_only=False):
    def result(source, message, engine='local'):
        return dict(source=source, answer=message, engine=engine, needs_human=source == MANUAL)

    def quote(engine='local'):
        draft = result(*stock_answer(q, groups, now), engine=engine)
        if '价格待确认' in draft['answer']:
            draft['needs_human'] = True
        return draft

    q = text.casefold().strip()
    if private(q):
        return result(MANUAL, '请通过原订单联系我核对，聊天里不用发密码、验证码或密钥。')
    site = site_answer(q, doc, names)
    if site:
        draft = result(*site)
        draft['needs_human'] = True  # Historical data is not an assurance of current permission.
        return draft
    if not knowledge_only and (STOCK.search(q) or re.fullmatch(
            r'(?:rs|vps)(?:\s*\d+)?(?:\s*g[\d.]+)?|g\d+(?:\.\d+)?', q.rstrip('？?！!。'))):
        return quote()

    def selected(entry, engine):
        _, _, _, record, section = entry
        if section is None:
            return result('客服知识库 · ' + record['title'], record['answer'], engine)
        return result(*guide_answer(record, doc, section), engine=engine)

    candidates = catalog_for(q, cfg['faqs'], doc['pages'])
    if candidates and candidates[0][0]:
        return selected(candidates[0], 'local')
    for slug, pattern in TOPICS.items():
        if re.search(pattern, q):
            page = next((p for p in doc['pages'] if p['slug'] == slug), None)
            if page:
                return result(*guide_answer(page, doc))
    generic = '这条信息我需要再核实一下，确认后回复你。'
    engine = 'local'
    if cfg['enabled'] and allow_ai and not knowledge_only:
        options = {'manual': '人工核对', 'stock': '实时库存、价格及预订档期'}
        options.update({item[1]: item[2] for item in candidates[:60]})
        chosen = support.classify(panel, text, options)
        if chosen == 'stock':
            return quote('ai')
        if chosen == 'manual':
            return result(MANUAL, generic, 'ai')
        if chosen:
            return selected(next(c for c in candidates if c[1] == chosen), 'ai')
        engine = 'fallback'
    if not knowledge_only and re.search(r'rs\d+|vps\d+|g12|g9\.5', q):
        return quote(engine)
    return result(MANUAL, generic, engine)


def context(panel, include_inventory=True):
    now = datetime.now(panel.TIMEZONE)
    warnings = []
    try:
        doc = knowledge(panel)
    except (sqlite3.Error, OSError, ValueError, KeyError, TypeError, AttributeError):
        doc = dict(prices={}, sites=[], pages=[], url='')
        warnings.append('教程库暂时不可用，价格、站点和教程需人工核对。')
    groups, totals = [], None
    if include_inventory:
        try:
            groups, totals = inventory(panel, now, doc['prices'])
        except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError):
            warnings.append('库存读取失败，请稍后重试。')
    return now, doc, groups, totals, warnings


def install(panel, names):
    support.install(panel)
    api = Blueprint('sales_api', __name__, url_prefix='/api/v1/sales')
    quota = support.Quota()

    @panel.app.route('/sales', methods=['GET', 'POST'])
    def sales_desk():
        question = request.form.get('question', '').strip()
        if request.method == 'POST' and not 0 < len(question) <= 300:
            abort(400)
        now, doc, groups, totals, warnings = context(panel)
        try:
            cfg = support.settings(panel)
        except support.DB_ERRORS:
            cfg = dict(faqs=[], enabled=False)
            warnings.append('客服库暂不可用，已退回本地教程和库存。')
        draft = answer(panel, question, groups, doc, names, now, cfg,
                       allow_ai=request.form.get('local') != '1') if question else {}
        return render_template('sales.html', groups=groups, totals=totals, warnings=warnings,
                               stamp=now.strftime('%Y-%m-%d %H:%M:%S'), question=question,
                               ai_enabled=cfg['enabled'], faq_count=len(cfg['faqs']),
                               site_count=len(doc['sites']), guide_count=len(doc['pages']), **draft)

    @api.before_request
    def guard():
        match = re.fullmatch('Bearer ([^ ]+)', request.headers.get('Authorization', ''), re.I)
        try:
            client = support.authorize(panel, match[1]) if match else None
        except support.DB_ERRORS:
            return jsonify(ok=False, error='service_unavailable'), 503
        if not client:
            return jsonify(ok=False, error='unauthorized'), 401, {'WWW-Authenticate': 'Bearer'}
        required = 'inventory' if request.endpoint == 'sales_api.stock' else 'support'
        if client['scope'] not in ('all', required):
            return jsonify(ok=False, error='forbidden'), 403
        if not quota.allow((str(panel.DB_PATH), client['id'])):
            return jsonify(ok=False, error='rate_limit'), 429, {'Retry-After': '60'}
        if request.query_string:
            return jsonify(ok=False, error='unexpected_query'), 400

    @api.after_request
    def no_cache(response):
        response.headers['Cache-Control'] = 'private, no-store'
        return response

    @api.get('/inventory')
    def stock():
        now, doc, groups, totals, warnings = context(panel)
        if totals is None:
            return jsonify(ok=False, error='inventory_unavailable'), 503
        items = [{k: g[k] for k in ('group_id', 'model', 'price', 'slots')} for g in groups if g['slots']]
        return jsonify(ok=True, as_of=now.isoformat(), groups=items, prices_available=not warnings,
                       stock=totals['stock'], future=totals['future'])

    @api.post('/knowledge')
    @api.post('/reply')
    def consult():
        if request.mimetype != 'application/json':
            return jsonify(ok=False, error='json_required'), 415
        if request.content_length is None or request.content_length > 4096:
            return jsonify(ok=False, error='invalid_size'), 413
        try:
            data = request.get_json(silent=True)
        except RecursionError:
            data = None
        q = data.get('question') if isinstance(data, dict) else None
        if (not isinstance(q, str) or not 0 < len(q.strip()) <= 300 or set(data) != {'question'}
                or re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff]', q)):
            return jsonify(ok=False, error='invalid_question'), 400
        local = request.path.endswith('/knowledge')
        now, doc, groups, totals, warnings = context(panel, not local)
        try:
            cfg = support.settings(panel)
        except support.DB_ERRORS:
            return jsonify(ok=False, error='knowledge_unavailable'), 503
        if warnings:
            return jsonify(ok=False, error='source_unavailable'), 503
        draft = answer(panel, q.strip(), groups, doc, names, now, cfg, knowledge_only=local)
        return jsonify(ok=True, as_of=now.isoformat(), **draft)

    panel.app.register_blueprint(api)
