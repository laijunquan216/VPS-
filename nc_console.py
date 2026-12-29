"""Single-shop control plane. No worker or external calls on import or on page load."""
from contextlib import closing
from datetime import datetime
from decimal import Decimal
import json
import os
import re
import sqlite3
from urllib.parse import urlsplit

from flask import flash, jsonify, redirect, render_template, request, url_for

import nc_memory
import nc_dialogue
import nc_support
import nc_purchase
import nc_ops
import nc_renewal
import nc_assistant
import nc_delivery
import nc_orders
import nc_ydisks as api
from ydisks_bridge import Bridge, Client, Hold, ident, require
from ydisks_sandbox import Sandbox, sample

SWITCHES = {
    'write_stock': ('库存同步', '按 NC 可售数量下调闲鱼库存'),
    'restock': ('自动补货', '两端曾一致，新增库存稳定 60 秒后补回'),
    'manage_dates': ('档期同步', '新增可订日期，清理已过期的零库存规格'),
    'process_orders': ('自动接单与邮件发货', '匹配付款订单，向买家确认邮箱并交给 NC 发货'),
    'auto_ship': ('闲鱼确认发货', '邮件发送成功后再更新平台状态'),
}
REASONS = dict(purchase_review='未匹配有效预留，请人工核对买家、商品、锁定时间与付款。',
               invalid_pool='普通账号需单规格，不能重复绑定同组现货。',
               pool_empty='该型号暂无现货，请核对订单。',pool_changed='报价已变化或需人工核对，请勿自动换档。',
               invalid_binding='商品、规格或 NC 档期重复，请检查绑定。',
               invalid_calendar='动态档期与现有商品或分组重复。',
               invalid_id='请检查店铺或商品 ID。', ambiguous_date='同组同日存在多个起止时间，不能自动匹配。',
               manual_delist='整件商品已售罄或没有有效档期，请人工核对下架。',
               shipment_uncertain='平台发货结果待核实，禁止重复确认。', dates_uncertain='请人工核对平台规格变更。',
               order_blocked='订单缺货或冲突，请核对订单。', check_delivery='请到订单管理核对邮件结果。',
               price_mismatch='成交金额不符，已拦截。', calendar_mismatch='请检查起租日期格式和价格。',
               check_stock_gap='库存差额待核对，不自动补货。', check_platform_shipment='请在闲鱼人工确认发货。',
               spec_mismatch='规格或售价与绑定不一致。', check_session='会话不唯一或已被人工接管。',
               calendar_changed='该商品已有其他分组或价格的历史映射，请核对原绑定。',
               calendar_template='请检查商品是否已有至少两行起租日期规格。',
               outside_window='订单在本次启用范围外，请人工核对。', old_order='订单已超过首次接单时限，请人工核对。',
               mapping_changed='订单绑定已变化，请核对原有商品和价格。',
               invalid_origin_or_token='地址须使用 HTTPS，本机回环地址可用 HTTP。')


def schema(db):
    nc_assistant.schema(db)
    nc_purchase.schema(db)
    db.execute("""CREATE TABLE IF NOT EXISTS nc_console(
        id INTEGER PRIMARY KEY CHECK(id=1), rev INTEGER NOT NULL DEFAULT 0,
        settings TEXT NOT NULL DEFAULT '{}', secret TEXT NOT NULL DEFAULT '',
        active INTEGER NOT NULL DEFAULT 0, started TEXT NOT NULL DEFAULT '',
        report TEXT NOT NULL DEFAULT '{}')""")
    db.execute('INSERT OR IGNORE INTO nc_console(id) VALUES(1)')
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='nc_console_gate'").fetchone():
        db.execute("""CREATE TABLE nc_console_gate(
            order_id INTEGER PRIMARY KEY REFERENCES nc_yd_orders(order_id),
            online INTEGER NOT NULL CHECK(online IN (0,1)))""")
        # Before v1.12 no origin marker existed. Protect pending orders of the configured shop.
        cfg = json.loads(state(db)['settings'])
        if cfg.get('cookie_id') and cfg.get('flags', {}).get('process_orders'):
            db.execute("""INSERT INTO nc_console_gate(order_id,online)
                SELECT o.id,? FROM nc_orders o JOIN nc_yd_orders y ON y.order_id=o.id
                WHERE o.shop=? AND o.state IN ('held','confirmed')""",
                (int(bool(cfg.get('check_online'))), cfg['cookie_id']))


def pause(db):
    db.execute('DELETE FROM nc_purchase_prompt')
    db.execute("UPDATE nc_orders SET state='cancelled' WHERE state='held' AND number LIKE 'NC-HOLD-%' AND channel='闲鱼'")
    db.execute("UPDATE nc_console SET active=0,rev=rev+1 WHERE id=1")


def state(db):
    return db.execute('SELECT * FROM nc_console WHERE id=1').fetchone()


def snapshot(panel, db):
    now = nc_orders.clock(panel)
    return now, api.inventory(panel, db, now)['items']


def options(panel, db, items):
    choices = {}
    for row in db.execute('SELECT id,name FROM server_groups ORDER BY sort_order,id'):
        choices['p:' + str(row['id'])] = '普通账号 · 统一价现货 · ' + row['name']
        choices['g:' + str(row['id'])] = '动态档期 · ' + row['name']
    for r in items:
        start, end = r['starts'], r['ends']
        date = lambda t: datetime.fromtimestamp(t, panel.TIMEZONE).strftime('%Y-%m-%d %H:%M')
        label = '预订 ' + date(start) + ' 至 ' if start else '现货至 '
        choices[r['sku']] = f"{r['model']} · {label}{date(end)} · {r['quantity']} 台"
    return choices


def target(b):
    return 'g:' + str(b['group_id']) if 'group_id' in b else b['sku']


def bindings(cfg):
    return cfg.get('bindings', []) + cfg.get('calendars', [])


def parse(form, old, choices, now):
    cfg = json.loads(old['settings'])
    shop = form.get('shop', '').strip()
    origin = form.get('origin', '').strip().rstrip('/')
    token = form.get('token', '').strip()
    if shop:
        ident(shop)
    if origin:
        require(len(origin) <= 300 and not re.search(r'[\s\\]', origin) and urlsplit(origin).port != 0, 'invalid_origin_or_token')
        Client(origin, 'validation', '/api/v1')
    require(not token or (origin and shop and token.isascii() and token.isprintable()
                          and ' ' not in token and len(token) <= 2048), '请先填写店铺、地址及有效令牌。')
    require(not (token and form.get('forget')), '请勿同时填写和清除令牌。')
    if (cfg.get('origin'), cfg.get('cookie_id')) != (origin, shop) or form.get('forget'):
        require(not old['secret'] or token or form.get('forget'), '更换店铺或地址须重新填写或清除令牌。')
    flags = {name: form.get(name) == '1' for name in SWITCHES}
    require(flags['write_stock'] or not (flags['manage_dates'] or flags['restock']), '请先开启库存同步。')
    require(flags['process_orders'] or not flags['auto_ship'], '请先开启自动接单与邮件发货。')
    settings = dict(origin=origin, cookie_id=shop, bindings=[], calendars=[], flags=flags)
    settings.update(assistant=form.get('assistant') == '1', service_model=form.get('service_model') == '1')
    settings.update(follow_up=form.get('follow_up') == '1', check_online=form.get('check_online') == '1')
    require(not settings['follow_up'] or flags['process_orders'], '邮箱跟进需先开启自动接单。')
    columns = [form.getlist(k) for k in ('item', 'target', 'price', 'key', 'name', 'value')]
    require(len({len(col) for col in columns}) == 1 and len(columns[0]) <= 50, '每店最多配置 50 条完整绑定。')
    for fields in zip(*columns):
        item, source, price, key, name, value = (v.strip() for v in fields)
        require(re.fullmatch(r'[0-9]{1,7}(?:\.[0-9]{1,2})?', price), '请输入有效的人民币单价，最多两位小数。')
        b = dict(item_id=ident(item), amount_cents=int(Decimal(price)*100))
        if source.startswith('g:'):
            require(source in choices and not (key or name or value), '动态档期仅需商品、分组和售价。')
            settings['calendars'].append(dict(b, group_id=int(source[2:])))
        else:
            require(all(len(v) <= 256 and (not v or v.isprintable()) for v in (key, name, value)), '规格格式错误。')
            b.update(sku=source, stock_key=key, spec_name=name, spec_value=value)
            require(source in choices or b in cfg.get('bindings', []), '该档期已不可售，请刷新库存。')
            settings['bindings'].append(b)
    settings['purchase_lock'] = form.get('purchase_lock')=='1'
    settings['multi_buy'] = form.get('multi_buy')=='1'
    require(not settings['multi_buy'] or settings['purchase_lock'],'多台合购需开启购买锁定。')
    settings['fresh_payment'] = form.get('fresh_payment')=='1'
    require(not settings['fresh_payment'] or flags['process_orders'],'平台复核需开启自动接单。')
    settings['split_buy'] = form.get('split_buy')=='1'
    settings['send_guide'] = form.get('send_guide')=='1'
    require(not settings['split_buy'] or settings['multi_buy'],'分单需先开启多台合购。')
    require(not settings['send_guide'] or flags['process_orders'],'教程提醒需开启自动接单。')
    if settings['purchase_lock']:
        require(settings['assistant'] and flags['process_orders'] and
                any(b['sku'].startswith('p:') for b in settings['bindings']),
                '购买锁定需要普通账号现货绑定、客服自动回复和自动接单。')
    nc_renewal.configure(form, settings, choices)
    if flags['manage_dates']:
        require(settings['calendars'], '请先绑定至少一个动态档期分组。')
    Bridge(dict(settings, cookie_id=shop or 'demo', since=now.isoformat()), None, None)
    if form.get('test_buyers','').strip():
        require(form.get('generative')=='1', '填写买家 ID 后必须启用限定测试。切回普通客服请先清空测试名单。')
    if form.get('generative') == '1':
        buyers = list(dict.fromkeys(re.split(r'[,，\s]+',form.get('test_buyers','').strip())))
        require(1 <= len(buyers) <= 10 and all(re.fullmatch(r'[0-9a-zA-Z_-]{1,64}',b)
                and b != shop for b in buyers), '请填写 1 至 10 个测试买家 ID。')
        require(len(settings['bindings'])==1 and not settings['calendars']
                and settings['bindings'][0]['sku'].startswith('p:'), '生成式测试仅支持一个普通账号现货商品。')
        require(settings['assistant'] and not settings['service_model'] and not any(flags.values())
                and not settings['auto_renew'] and not settings['expiry_alert'],
                '生成式测试需勾选客服自动回复，并关闭旧 AI 辅助、库存、接单、续租与提醒。')
        settings.update(generative=True, test_buyers=buyers)
    return settings, token


def describe(code):
    return nc_ops.REASONS.get(code, REASONS.get(code, code))


def ready(panel, db, cfg, secret, now, items):
    require(cfg.get('cookie_id') and cfg.get('origin') and secret, '请配置店铺、Ydisks 地址和令牌。')
    require(bindings(cfg) and (cfg.get('auto_renew') or cfg.get('assistant') or any(cfg['flags'].values())), '请保存商品绑定并开启至少一项功能。')
    if cfg['flags']['process_orders']:
        require(db.execute("""SELECT 1 FROM global_config WHERE notify_email_enabled=1
                          AND trim(smtp_host)<>'' AND trim(smtp_from)<>''""").fetchone(), '请先配置并开启邮件通知。')
    if cfg.get('generative'):
        require(nc_dialogue.product(panel,db,cfg['bindings']),
                '请在 AI 知识中心启用与绑定机型同名的商品资料。')
        require(cfg.get('test_buyers') and nc_support.settings(panel)['enabled'],
                '请先配置并启用模型、设置测试买家。')
    # Refuse duplicate calendar dates before live work starts.
    check = Bridge(dict(cfg, since=now.isoformat()), None, None)
    for item, c in check.calendars.items():
        check.map_dates(item, c, items)


def active(db, rev):
    require(db.execute('SELECT 1 FROM nc_console WHERE id=1 AND active=1 AND rev=?',
                       (rev,)).fetchone(), 'paused')


def local_port(panel, shop, rev, allow_orders):
    def call(method, path, data):
        action = path.lstrip('/')
        require(action == 'inventory' or (allow_orders and action in
                ('orders', 'payment', 'status', 'email', 'ack')), 'forbidden')
        try:
            with closing(panel.get_conn()) as db, db:
                db.execute('BEGIN' if action in ('inventory', 'status') else 'BEGIN IMMEDIATE')
                active(db, rev)
                fields = api.validate(action, data if data is not None else {})
                result = api.dispatch(panel, db, nc_orders.clock(panel), shop, action, fields)
                if action in ('orders', 'email'):
                    online = int(bool(json.loads(state(db)['settings']).get('check_online')))
                    db.execute("""INSERT INTO nc_console_gate(order_id,online)
                        SELECT o.id,? FROM nc_orders o JOIN nc_yd_orders y ON y.order_id=o.id
                        WHERE o.shop=? AND o.channel='闲鱼' AND o.number=?
                        ON CONFLICT(order_id) DO UPDATE SET online=max(online,excluded.online)""",
                        (online, shop, fields['order_no']))
                return dict(ok=True, **result)
        except api.Rejected as exc:
            return dict(ok=False, error=exc.code)
        except (nc_orders.Conflict, nc_delivery.Invalid):
            return dict(ok=False, error='manual_review')
    return call


def trial_tick(panel):
    tick(panel, trial_only=True)


def tick(panel, trial_only=False):
    # Dedicated scheduler pool, nonblocking cross-process lock, no SMTP in this worker.
    import fcntl
    with closing(panel.get_conn()) as db:
        if not trial_only:
            with db:
                nc_memory.expire(db,int(nc_orders.clock(panel).timestamp()*1000))
        row = state(db)
        if not row['active']:
            return
        cfg, rev = json.loads(row['settings']), row['rev']
        flags = cfg['flags']
        if trial_only and not (cfg.get('generative') and cfg.get('assistant')
                               and not any(flags.values()) and not cfg.get('auto_renew')):
            return
        diagnostics = []
        notes, totals, turn = [], {}, {}
        alerts = []
        online = None

        def emit(event, **details):
            if event=='model_trace':
                diagnostics.append(details['label'])
                return
            totals[event] = totals.get(event, 0) + 1
            if event in ('attention', 'check_stock_gap', 'check_after_sale', 'check_platform_shipment',
                         'shipment_deferred', 'email_timeout', 'email_invalid', 'service_manual', 'service_uncertain'):
                alerts.append((details.get('reason', event), details.get('order', ''), details.get('item', '')))
            if event == 'stock_turn':
                turn.update(details)
            if event in ('attention', 'check_delivery', 'check_stock_gap', 'check_after_sale',
                         'check_platform_shipment', 'shipment_deferred') and len(notes) < 10:
                notes.append(' '.join([details.get('item', ''), details.get('order', ''),
                                       describe(details.get('reason', event))]).strip())

        try:
            shop = ident(cfg['cookie_id'])
            remote = Client(cfg['origin'], panel.decrypt_credential(row['secret']), '/api/v1')

            def yd(method, path, data=None):
                active(db, rev)
                nonlocal online
                try:
                    if cfg.get('generative') and method != 'GET':
                        require(method == 'POST' and path == '/chat/messages' and data
                            and data.get('account_id') == shop
                            and data.get('peer_user_id') in cfg.get('test_buyers', [])
                            and data.get('item_id') == cfg['bindings'][0]['item_id'], 'check_session')
                    response = remote(method, path, data)
                except Exception:
                    online = False
                    raise
                if online is None:
                    online = True
                return response

            path = str(panel.DB_PATH) + '.yd-' + api.digest(shop)[:24]
            with open(path + '.lock', 'a') as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return
                active(db, rev)
                if cfg.get('check_online'):
                    status = yd('GET', '/accounts/runtime-status').get(shop, {})
                    require(status.get('connected') is True, 'account_offline')
                os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
                with closing(sqlite3.connect(path)) as ledger:
                    nc = local_port(panel, shop, rev, flags['process_orders'])
                    bridge = Bridge(dict(cfg, since=row['started']), nc, yd, ledger, emit,
                                    lambda: nc_orders.clock(panel).timestamp())
                    bridge.select_stock = lambda order,b,slots: nc_assistant.select_offer(
                        db,shop,rev,order,b,slots,bridge.clock())
                    if cfg.get('purchase_lock'):
                        if cfg.get('split_buy'):
                            bridge.split_target=lambda o: nc_purchase.split_target(panel,db,shop,rev,o)
                        bridge.checkout = lambda order,b: nc_purchase.attach(panel,db,shop,rev,order,b)
                        bridge.reserved = lambda: nc_purchase.reserved(
                            db,shop,rev,int(bridge.clock()),ledger if bridge.split_target else None)
                    # A paused shop may have been manually restocked or sold meanwhile.
                    ledger.execute('DELETE FROM observed WHERE since < ?', (bridge.since,))
                    errors = 0
                    if flags['write_stock'] or flags['process_orders']:
                        errors = bridge.run(rotate_stock=True, sync_stock=flags['write_stock'], **flags)
                    if cfg.get('auto_renew'):
                        errors += nc_renewal.poll(panel, db, bridge, cfg, rev)
                    if cfg.get('assistant'):
                        errors += nc_assistant.poll(panel, db, ledger, cfg, row['started'], yd, emit)
        except Exception as exc:
            errors = 1
            reason = str(exc) if isinstance(exc, Hold) else type(exc).__name__
            notes.append(describe(reason))
            alerts.append((reason, '', ''))
            if reason == 'account_offline':
                online = None
        if online is False:
            alerts.append(('link_down', '', ''))
        summary = dict(stamp=nc_orders.clock(panel).strftime('%m-%d %H:%M:%S'), errors=errors,
                       notes=notes, totals=totals, turn=turn)
        if cfg.get('generative'):
            previous=json.loads(row['report'])
            traces=previous.get('diagnostics',[]) if isinstance(previous,dict) else []
            summary['diagnostics']=(traces+[summary['stamp']+' · '+d for d in diagnostics])[-12:]
        with db:
            saved = db.execute('UPDATE nc_console SET report=? WHERE id=1 AND rev=? AND active=1',
                       (json.dumps(summary), rev))
            if saved.rowcount:
                nc_ops.events(db, int(nc_orders.clock(panel).timestamp()), cfg['cookie_id'], alerts, online)


def install(panel):
    nc_assistant.install(panel)
    nc_renewal.install(panel)

    @panel.app.route('/sales/console', methods=['GET', 'POST'])
    def sales_console():
        simulation = None
        with closing(panel.get_conn()) as db, db:
            form = request.form
            action = form.get('action')
            if request.method == 'POST':
                db.execute('BEGIN IMMEDIATE' if action != 'simulate' else 'BEGIN')
            else:
                db.execute('BEGIN')
            row = state(db)
            cfg = json.loads(row['settings'])
            if request.method == 'POST' and action == 'pause':
                pause(db)
                flash('已暂停后续调用。已提交的邮件请在订单管理核对。', 'success')
                return redirect(url_for('sales_console'), 303)
            now, items = snapshot(panel, db)
            choices = options(panel, db, items)
            if request.method == 'POST':
                try:
                    require(form.get('rev') == str(row['rev']), '配置已变化，请刷新后重试。')
                    if action == 'simulate':
                        scenario = form.get('scenario')
                        require(scenario in ('success', 'price', 'failure'), '请选择联调场景。')
                        demo = not bindings(cfg)
                        test, stock = sample(now.timestamp()) if demo else (dict(cfg, cookie_id=cfg['cookie_id'] or 'demo',
                            since=now.isoformat()), items)
                        flags = dict.fromkeys(SWITCHES, True) if demo else cfg['flags']
                        steps, errors = Sandbox(test, stock, now.timestamp(), scenario).run(test, flags)
                        simulation = dict(steps=steps, errors=[describe(e) for e in errors], demo=demo)
                    elif action == 'save':
                        require(not row['active'], '请先暂停再修改。')
                        settings, token = parse(form, row, choices, now)
                        secret = '' if form.get('forget') else row['secret']
                        if token:
                            require(not panel.is_encrypted_credential(token), '请填写 Ydisks 原始令牌。')
                            secret = panel.encrypt_credential(token)
                        db.execute("""UPDATE nc_console SET settings=?,secret=?,rev=rev+1,report='{}'
                                      WHERE id=1""", (json.dumps(settings), secret))
                        flash('已保存。当前仍暂停，可先运行模拟联调。', 'success')
                    elif action == 'activate':
                        require(not row['active'] and form.get('confirm') == 'yes', '请确认启用真实联动。')
                        ready(panel, db, cfg, row['secret'], now, items)
                        db.execute("""UPDATE nc_console SET active=1,rev=rev+1,started=?,report='{}'
                                      WHERE id=1""", (now.isoformat(),))
                        flash('真实联动已开启，每分钟巡检一次。', 'success')
                    else:
                        raise Hold('未知操作。')
                except (Hold, ValueError) as exc:
                    flash(describe(str(exc)) if isinstance(exc, Hold) else '请检查地址和绑定内容。', 'error')
                if simulation is None:
                    return redirect(url_for('sales_console'), 303)
            return render_template('sales_console.html', cfg=cfg, rev=row['rev'], running=row['active'],
                                   saved=bool(row['secret']), summary=json.loads(row['report']),
                                   switches=SWITCHES, rows=bindings(cfg), choices=choices, target=target,
                                   items=items, simulation=simulation)

    @panel.app.post('/sales/console/check')
    def console_check():
        """Only inspect the saved token and cached account state. Never start a worker."""
        with closing(panel.get_conn()) as db:
            row = state(db)
            cfg = json.loads(row['settings'])
        if row['active'] or request.form.get('rev') != str(row['rev']) or not row['secret']:
            return jsonify(error='请暂停联动、保存连接并刷新页面。'), 409
        flags = cfg.get('flags', {})
        needed = {'accounts:read', 'items:read'}
        if flags.get('write_stock'):
            needed.add('items:manage')
        if flags.get('manage_dates'):
            needed.add('nc:specs')
        if flags.get('process_orders') or cfg.get('auto_renew'):
            needed.add('orders:read')
        if flags.get('process_orders') or cfg.get('assistant'):
            needed.update(('chat:read', 'chat:send'))
        if flags.get('auto_ship') or cfg.get('fresh_payment'):
            needed.add('nc:consign')
        try:
            client = Client(cfg['origin'], panel.decrypt_credential(row['secret']), '/api/v1')
            info = client('GET', '/token-info')
            if info.get('success') is not True or not isinstance(info.get('scopes'), list):
                return jsonify(error='令牌信息格式异常，请核对 Ydisks 版本。'), 502
            missing = sorted(needed.difference(info['scopes']))
            status = '未检测账号'
            if 'accounts:read' not in missing:
                accounts = client('GET', '/accounts/runtime-status')
                account = accounts.get(cfg['cookie_id'])
                status = ('未找到店铺，请核对 ID' if account is None else
                          '账号在线' if account.get('connected') is True else '账号未连接')
            return jsonify(status=status, missing=missing, online=status == '账号在线')
        except Exception as exc:
            reason = {'http_401': '令牌无效或已失效', 'http_403': '访问被拒绝，请核对令牌权限',
                      'http_404': '找不到检测接口，请核对地址和版本'}.get(str(exc))
            return jsonify(error=reason or '检测失败，请检查服务、网络及返回格式。'), 502

    @panel.app.post('/sales/console/specs')
    def console_specs():
        # The endpoint comes solely from the previously saved shop configuration.
        try:
            with closing(panel.get_conn()) as db:
                row = state(db)
                cfg = json.loads(row['settings'])
                require(not row['active'] and request.form.get('rev') == str(row['rev']) and row['secret'])
                item = ident(request.form.get('item', ''))
                client = Client(cfg['origin'], panel.decrypt_credential(row['secret']), '/api/v1')
                response = client('GET', '/items/%s/%s/stock' % (cfg['cookie_id'], item))
                product = response['data']
                require(response['success'] is True and product['item_id'] == item)
                skus = [{k: r[k] for k in ('key', 'spec_name', 'spec_value', 'price_cents', 'quantity')}
                        for r in product['skus']]
                return jsonify(skus=skus), 200, {'Cache-Control': 'private, no-store'}
        except Exception:
            return jsonify(error='读取失败，请检查已保存的店铺、令牌权限和商品 ID。'), 400


def before_delivery(panel, oid):
    """Optional fresh order/online check. Do not hold a SQLite transaction over HTTP."""
    with closing(panel.get_conn()) as db:
        row = state(db)
        cfg = json.loads(row['settings'])
        gate = db.execute("""SELECT g.online,o.shop FROM nc_console_gate g
                             JOIN nc_orders o ON o.id=g.order_id WHERE g.order_id=?""", (oid,)).fetchone()
        if gate and (not row['active'] or cfg.get('cookie_id') != gate['shop']
                     or not cfg.get('flags', {}).get('process_orders')
                     or (gate['online'] and not cfg.get('check_online'))):
            return False
        group=db.execute('SELECT * FROM nc_bundle WHERE id=?',(oid,)).fetchone()
        if group and (not gate or not cfg.get('multi_buy')):
            return False
        if not group and not gate and (not cfg.get('check_online') or not cfg.get('flags', {}).get('process_orders')):
            return True
        shop = cfg['cookie_id']
        o = db.execute(api.LEDGER + ' AND o.id=?', (shop, oid)).fetchone()
        if not o or o['payment'] != 'paid':
            return not group
        if not row['active']:
            return False
        try:
            client = Client(cfg['origin'], panel.decrypt_credential(row['secret']), '/api/v1')
            if cfg.get('check_online'):
                require(client('GET', '/accounts/runtime-status')[shop]['connected'] is True, 'account_offline')
            b = Bridge(dict(cfg, since=row['started']), None, client)
            num = ident(o['number'])
            numbers=nc_purchase.split_numbers(db,o) if group else []
            if numbers:
                require(cfg.get('split_buy'),'mapping_changed')
                detail=b.combined(numbers)
            else:
                detail=b.detail(num)
            require(detail['buyer_id'] == o['buyer'], 'ownership_or_status')
            if detail['status'] in ('refunding','cancelled','refunded'):
                local_port(panel, shop, row['rev'], True)('POST', '/payment',
                    dict(order_no=num, buyer_id=o['buyer'], status='review', amount_cents=o['cents']))
                return False
            sku = o['slot'].split('/', 1)[1]
            require(detail['item_id'] in b.bindings and detail['status'] == 'pending_ship'
                    and not detail.get('system_shipped') and not detail.get('is_bargain')
                    and detail.get('quantity') == (str(group['units']) if group else '1') and Decimal(detail['amount'])*100 == o['cents'],
                    'check_payment')
            if detail['item_id'] in b.calendars:
                from ydisks_bridge import day, spec
                c = b.calendars[detail['item_id']]
                require(sku.startswith(str(c['group_id']) + '/future/') and c['amount_cents'] == o['cents']
                        and spec(detail) == ('起租日期', day(o['starts'])), 'mapping_changed')
            else:
                source=b.binding(detail)['sku']
                from ydisks_bridge import pool_matches
                require(source==sku or pool_matches(source,sku),'mapping_changed')
                if group:
                    require(detail['item_id']==group['item'] and pool_matches(source,sku),'mapping_changed')
            if cfg.get('fresh_payment'):
                for n in numbers or [num]:
                    result=client('POST','/orders/'+ident(n)+'/nc-check',dict(
                        cookie_id=shop,item_id=detail['item_id'],buyer_id=o['buyer'],
                        quantity='1' if numbers else detail['quantity'],
                        amount_cents=group['unit_price'] if numbers else o['cents'],
                        spec_name=detail.get('spec_name',''),spec_value=detail.get('spec_value',''),
                        delivery='check'))
                    require(result.get('success') is True and result.get('status')=='payable','check_payment')
            active(db, row['rev'])
            return True
        except Exception as exc:
            code = str(exc) if isinstance(exc, Hold) else 'link_down'
            nc_ops.events(db, int(nc_orders.clock(panel).timestamp()), shop, [(code, o['number'], '')], False)
            return False
