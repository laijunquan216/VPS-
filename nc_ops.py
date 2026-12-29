"""Persistent sales incidents. Never persist raw exceptions, addresses or chat content."""
from contextlib import closing
from datetime import datetime
import http.client
import json
import os
import re

from flask import abort, flash, redirect, render_template, request, url_for

import nc_orders

LABELS = dict(attention='待核实', address='等待邮箱', reserved='等待预订档期', deploy='等待部署',
              sending='待发货', sent='已交付', held='库存锁定')
REASONS = dict(
    split_timeout='分单未收齐或预留已失效，请核对已付款订单，勿重复收款。',
    split_changed='分单商品、数量、金额或归属异常，已停止自动处理。',
    price_mismatch='订单实付与报价不符，请核实单价和数量。',
    manual_order='订单数量、议价或发货状态不符合自动处理条件。',
    purchase_review='订单与预留的买家、件数、时间或商品不符，需人工核对。',
    shipment_uncertain='平台发货结果不确定，请核实后人工处理，禁止重复确认。',
    gate_wait='发货等待平台复核，请检查原店铺、自动接单、在线检查和订单状态。',
    renew_match='找不到唯一对应的在租订单，需人工核对买家与机型。',
    renew_conflict='续租档期冲突、临近重置或服务器状态变化，未自动延期。',
    renew_detail='续租单时间、规格、金额或付款信息异常，未自动延期。',
    renew_review='续租后发现退款或订单异常，未缩短租期，请核实。',
    due_soon='租期将在 24 小时内结束，请核实续租或交接。',
    check_payment='平台付款或商品信息不符，已暂停邮件发送，请核实订单。',
    ownership_or_status='订单归属或状态不一致，请核对平台记录。',
    changed_address='邮箱消息已变化，请核实买家身份及最新地址。',
    account_offline='闲鱼账号未连接，已暂停本轮联动。请检查 Ydisks 登录状态。',
    link_down='无法完成 Ydisks 请求，请检查连接、令牌及权限。恢复后核查待发货订单。',
    email_timeout='等待邮箱或确认超过 30 分钟，已转人工。核实买家后可在订单管理绑定邮箱。',
    email_invalid='邮箱格式无效，已提示买家重新提交。', multiple_addresses='出现多个邮箱，请人工核实。',
    review_refund='买家申请退款或取消，请核实付款与交付状态。',
    check_after_sale='平台状态有变，请核实售后。', check_stock_gap='库存与平台不一致，请核实后补货。',
    shipment_deferred='已交付，平台确认暂停。', message_uncertain='聊天消息发送结果不明，禁止盲目重发。',
    wait_deploy='已到交接时间，尚未完成部署，请检查任务日志。', need_mail='已付款超过 30 分钟，仍未绑定邮箱。',
    paid_review='付款或退款待核实，禁止继续发货。', refunded='已退款，请核实原租户交接。',
    failed='邮件或部署检查失败，请核实后重试。', uncertain='邮件结果不确定，请先查 SMTP 接收记录。',
    stopped='邮件已停止，需核实交付。', service_manual='客服会话需要人工接管。', service_uncertain='客服发送结果待核实。')


def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nc_incidents(
        id INTEGER PRIMARY KEY AUTOINCREMENT, shop TEXT NOT NULL, ref TEXT NOT NULL, kind TEXT NOT NULL, code TEXT NOT NULL,
        created INTEGER NOT NULL, seen INTEGER NOT NULL, ack INTEGER, notified TEXT DEFAULT '',
        UNIQUE(shop,ref,kind,code))""")


def issue(db, ts, shop, ref, kind, code):
    db.execute("""INSERT INTO nc_incidents(shop,ref,kind,code,created,seen)
                  VALUES(?,?,?,?,?,?) ON CONFLICT(shop,ref,kind,code)
                  DO UPDATE SET seen=excluded.seen""", (shop, ref, kind, code, ts, ts))


def events(db, ts, shop, alerts, connected):
    with db:
        if connected:
            db.execute("DELETE FROM nc_incidents WHERE shop=? AND kind='连接'", (shop,))
        for code, number, item in alerts:
            if code in ('account_offline', 'link_down'):
                issue(db, ts, shop, '', '连接', code)
            elif number:
                issue(db, ts, shop, number, '平台订单', code)
            elif item and code in ('service_manual','service_uncertain'):
                issue(db, ts, shop, item, '客服会话', code)
            elif item:
                issue(db, ts, shop, item, '商品', code)
            else:
                issue(db, ts, shop, '', '巡检', code)


def orders(db, ts):
    rows = db.execute("""SELECT o.*, y.payment, d.status AS mail, d.due, d.reason,
        EXISTS(SELECT 1 FROM task_queue t WHERE t.server_id=o.server_id
               AND t.status IN ('queued','running','retrying')) AS busy
        FROM nc_orders o LEFT JOIN nc_delivery d ON d.order_id=o.id
        LEFT JOIN nc_bundle b ON b.id=o.id LEFT JOIN nc_yd_orders y ON y.order_id=coalesce(b.parent,o.id)
        WHERE (o.state='confirmed' AND o.ends>?) OR (o.state='held' AND o.expires>?)
           OR d.status='uncertain' OR (y.payment='paid_review' AND o.state NOT IN ('closed','cancelled'))
        ORDER BY o.ends,o.id""", (ts, ts))
    for r in rows:
        code = ''
        if r['payment'] in ('refunded', 'paid_review'):
            code = r['payment']
        elif r['mail'] in ('failed', 'uncertain', 'stopped'):
            code = r['mail']
        elif r['mail'] in ('queued','retry') and r['reason']=='等待店铺启用或平台复核':
            code = 'gate_wait'
        elif r['state'] == 'held':
            status = 'held'
        elif not r['mail']:
            status = 'address'
            if r['payment'] == 'paid' and ts - r['confirmed_at'] >= 1800:
                code = 'need_mail'
        elif r['mail'] == 'sent':
            status = 'sent'
        elif r['starts'] > ts:
            status = 'reserved'
        elif r['mail'] == 'waiting' or r['busy']:
            status = 'deploy'
            if r['mail'] == 'waiting' and ts >= r['starts'] + 1800:
                code = 'wait_deploy'
        else:
            status = 'sending'
        yield dict(r, stage='attention' if code else status, code=code)


def telegram_config():
    token, chat = (os.getenv('NC_OPS_' + k, '').strip() for k in ('BOT_TOKEN', 'CHAT_ID'))
    if re.fullmatch(r'[0-9]+:[a-zA-Z0-9_-]+', token) and re.fullmatch(r'-?[0-9]+', chat):
        return token, chat


def telegram(config, text):
    token, chat = config
    with closing(http.client.HTTPSConnection('api.telegram.org', timeout=6)) as conn:
        conn.request('POST', '/bot' + token + '/sendMessage', json.dumps(dict(chat_id=chat, text=text)).encode(),
                     {'Content-Type': 'application/json'})
        with conn.getresponse() as res:
            return res.status == 200 and json.loads(res.read(65536)).get('ok') is True


def tick(panel):
    ts = int(nc_orders.clock(panel).timestamp())
    config = telegram_config()
    with closing(panel.get_conn()) as db:
        with db:
            db.execute('BEGIN IMMEDIATE')
            active = set()
            console = panel.nc_console.state(db)
            settings = json.loads(console['settings'])
            for o in orders(db, ts):
                code = o['code']
                if (not code and o['stage']=='sent' and o['ends']-ts <= 86400
                        and settings.get('expiry_alert') and settings.get('cookie_id') == o['shop']
                        and o['channel']=='闲鱼' and o['payment']=='paid'):
                    code = 'due_soon'
                if code:
                    key = (o['shop'], str(o['id']), code)
                    active.add(key)
                    issue(db, ts, key[0], key[1], 'NC 订单', key[2])
            for r in db.execute("SELECT * FROM nc_incidents WHERE kind='NC 订单'").fetchall():
                if (r['shop'], r['ref'], r['code']) not in active:
                    db.execute('DELETE FROM nc_incidents WHERE id=?', (r['id'],))
            if not config:
                return
            rows = db.execute("""SELECT * FROM nc_incidents WHERE ack IS NULL AND notified=''
                                 ORDER BY id LIMIT 10""").fetchall()
            if not rows:
                return
            db.executemany("UPDATE nc_incidents SET notified='待核实' WHERE id=?", [(r['id'],) for r in rows])
        # One digest, claim before sending. Never retry an ambiguous HTTP result.
        lines = ['NC 销售异常 · 请在后台核实']
        for r in rows:
            ref = r['ref'][-6:]
            lines.append(f"#{r['id']} {r['kind']} {ref} · " + panel.nc_console.describe(r['code']))
        ok = False
        try:
            ok = telegram(config, '\n'.join(lines))
        except Exception:
            pass  # transport exceptions may contain the token
        if ok:
            with db:
                db.executemany("UPDATE nc_incidents SET notified='已通知' WHERE id=? AND notified='待核实'",
                               [(r['id'],) for r in rows])


def install(panel):
    @panel.app.route('/sales/ops', methods=['GET', 'POST'])
    def sales_ops():
        ts = int(nc_orders.clock(panel).timestamp())
        with closing(panel.get_conn()) as db, db:
            if request.method == 'POST':
                form = request.form
                if form.get('action') not in ('ack', 'reopen'):
                    abort(400)
                ack = ts if form['action'] == 'ack' else None
                updated = db.execute("""UPDATE nc_incidents SET ack=? WHERE id=? AND seen=?
                                        AND ack IS ?""", (ack, form.get('id'), form.get('seen'),
                                                          None if ack else form.get('ack')))
                if not updated.rowcount:
                    abort(409)
                flash('已更新告警标记。订单、库存和发货状态未改变。', 'success')
                return redirect(url_for('sales_ops'), 303)
            history = request.args.get('history') == '1'
            page = max(1, min(100000, request.args.get('page', 1, type=int)))
            alerts = db.execute("""SELECT * FROM nc_incidents WHERE (ack IS NOT NULL)=?
                                   ORDER BY created DESC,id DESC LIMIT 31 OFFSET ?""", (history, 30*(page-1))).fetchall()
            renewal_numbers = {r['ref'] for r in alerts if r['kind']=='平台订单' and db.execute(
                'SELECT 1 FROM nc_renewals WHERE shop=? AND number=?', (r['shop'],r['ref'])).fetchone()}
            data = list(orders(db, ts))
            counts = {k: sum(o['stage'] == k for o in data) for k in LABELS}
            stage = request.args.get('stage')
            return render_template('sales_ops.html', alerts=alerts[:30], more=len(alerts)>30,
                page=page, history=history, rows=[o for o in data if not stage or o['stage']==stage],
                renewal_numbers=renewal_numbers, labels=LABELS, counts=counts, stage=stage, enabled=bool(telegram_config()),
                describe=panel.nc_console.describe,
                date=lambda t: datetime.fromtimestamp(t, panel.TIMEZONE).strftime('%m-%d %H:%M'))
