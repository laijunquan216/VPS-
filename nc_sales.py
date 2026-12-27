"""Read-only sales desk. No order processing, delivery or customer messaging."""
from contextlib import closing
from datetime import datetime, timedelta
from html import unescape
import json
from pathlib import Path
import re
import sqlite3

from flask import abort, render_template, request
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
        group = groups.setdefault(gid, dict(model=row['model'], price=prices.get(str(gid), ''),
                                             stock={}, future={}))
        if row['held'] or row['is_renewed'] or panel.is_before_renew_until(row, now):
            totals['held'] += 1
            continue
        reset = panel.build_effective_reset_datetime(row, now)
        if row['is_rented']:
            end = panel.build_server_reset_datetime(row, reset + timedelta(minutes=1))
            kind, label = 'future', f'{reset:%Y-%m-%d %H:%M} 至 {end:%Y-%m-%d %H:%M}'
        else:
            kind, label = 'stock', f'可用至 {reset:%Y-%m-%d %H:%M}'
        slots = group[kind]
        slots[label] = slots.get(label, 0) + 1
        totals[kind] += 1
    for group in groups.values():
        for kind in ('stock', 'future'):
            group[kind] = sorted(group[kind].items())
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
    'schedule': '休眠', 'monitor': '限速面板|仅监控|监控\\s*rss|自动恢复|g12.*限速',
    'balance': '双机|(?:两台|多台).*(?:管理|分配|设置|配置|怎么配|分工|vt|qb)', 'limits': '单种限速', 'traffic': '双轨|入账',
    'rss-faq': '没进种|不进种|不下种', 'rules': '被拒|拒绝规则',
    'io': '没速度|0 b/s', 'rss': 'rss.*(复制|链接|地址|获取|生成)|怎么.*(获取|生成).*rss',
    'glossary': '分享率|什么是hr|free', 'handover': '登录不上|找不到下载器',
    'vertex': 'vertex|\\bvt\\b|刷流教程|设置\\s*rss',
}


def reply(text, groups, doc, names, now):
    q = text.lower().strip()
    manual = ('人工核对', '请通过原订单联系我核对，聊天里不用发密码、验证码或密钥。')
    if re.search(r'订单|发货|付款|支付|退款|续租|续费|密码|密钥|邮箱|@|cookie|https?://|我的|我租|我买|我这台|我那台|到期提醒', q):
        return manual
    if re.search(r'到期|几号重置|租期', q) and not re.search(r'现货|在售|现在租|现在买|现在的服务器', q):
        return manual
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
    for slug, pattern in TOPICS.items():
        if not re.search(pattern, q):
            continue
        page = next((p for p in doc['pages'] if p['slug'] == slug), None)
        if page:
            parts = re.findall(r'<(?:p|li|blockquote)\b[^>]*>(.*?)</(?:p|li|blockquote)>', page['body'], re.S)
            excerpt = unescape(re.sub('<[^>]+>', '', '\n'.join(parts[:2]))).strip()
            if len(excerpt) > 260:
                excerpt = excerpt[:260] + '…'
            link = doc['url'].removesuffix('/inventory') + '/docs/' + slug if doc['url'] else ''
            return '已发布教程', '\n'.join(filter(None, [excerpt, '详见《' + page['title'] + '》', link]))
        break
    if re.search(r'现货|现在的服务器|库存|有货|没货|还有吗|有机|有空|有两台|档期|预[订定]|多少钱|价格|报价|能租|可用到|现在租|现在买|几号有|啥时候有|什么时候有|rs\d+|vps\d+|g12|g9\.5', q):
        return stock_answer(q, groups, now)
    return '人工核对', '这条信息我需要再核实一下，确认后回复你。'


def install(panel, names):
    @panel.app.route('/sales', methods=['GET', 'POST'])
    def sales_desk():
        question = request.form.get('question', '').strip()
        if request.method == 'POST' and not 0 < len(question) <= 300:
            abort(400)
        now = datetime.now(panel.TIMEZONE)
        warnings = []
        try:
            doc = knowledge(panel)
        except (sqlite3.Error, OSError, ValueError, KeyError, TypeError):
            doc = dict(prices={}, sites=[], pages=[], url='')
            warnings.append('教程库暂时不可用，价格、站点和教程需人工核对。')
        try:
            groups, totals = inventory(panel, now, doc['prices'])
        except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError):
            groups, totals = [], None
            warnings.append('库存读取失败，请稍后重试。')
        source, answer = reply(question, groups, doc, names, now) if question else ('', '')
        return render_template('sales.html', groups=groups, totals=totals, warnings=warnings,
                               stamp=now.strftime('%Y-%m-%d %H:%M:%S'), question=question,
                               source=source, answer=answer)
