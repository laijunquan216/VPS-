"""Opt-in mail delivery. No network call inside a database transaction."""
from contextlib import closing, suppress
from datetime import datetime
from email.message import EmailMessage
from email.utils import make_msgid
import re
import smtplib
import ssl

LABELS = dict(waiting='等待预订交接', queued='待发货', sending='正在发送', retry='等待重试',
              sent='已发货', failed='需处理', uncertain='结果待核实', stopped='已停止')
DELAYS = (60, 300, 900)


class Invalid(ValueError):
    pass


def schema(db):
    # Keep the V1.2 ledger and its backup format intact.
    db.execute("""CREATE TABLE IF NOT EXISTS nc_delivery(
        order_id INTEGER PRIMARY KEY REFERENCES nc_orders(id), address TEXT NOT NULL,
        masked TEXT NOT NULL, message_id TEXT NOT NULL UNIQUE, log_id INTEGER,
        status TEXT NOT NULL CHECK(status IN ('waiting','queued','sending','retry','sent','failed','uncertain','stopped')),
        due INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0,
        revision INTEGER NOT NULL DEFAULT 1, updated INTEGER NOT NULL, reason TEXT NOT NULL DEFAULT '',
        sent INTEGER)""")
    db.execute("CREATE INDEX IF NOT EXISTS nc_delivery_due ON nc_delivery(status,due)")

    # Child rows protect each machine/log. Only the parent owns the SMTP attempt.
    db.execute("""CREATE TRIGGER IF NOT EXISTS nc_bundle_delivery AFTER UPDATE ON nc_delivery
        WHEN EXISTS (SELECT 1 FROM nc_bundle WHERE parent=NEW.order_id AND id=NEW.order_id)
        BEGIN
          UPDATE nc_delivery SET address=NEW.address,masked=NEW.masked,status=NEW.status,
            due=NEW.due,attempts=NEW.attempts,failures=NEW.failures,revision=NEW.revision,
            updated=NEW.updated,reason=NEW.reason,sent=NEW.sent
          WHERE order_id IN (SELECT id FROM nc_bundle WHERE parent=NEW.order_id AND id!=NEW.order_id);
        END""")


def mailbox(raw):
    value = raw.strip(' ')
    local, _, domain = value.partition('@')
    if (len(value) > 254 or not re.fullmatch(r"[a-zA-Z0-9_+.!#$%&'*=/^?~{}|-]{1,64}", local)
            or '..' in local or local.startswith('.') or local.endswith('.')
            or '.' not in domain or not all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', x)
                                            for x in domain.split('.'))):
        raise Invalid('请填写一个完整邮箱，不能包含姓名、多收件人或换行。')
    return local + '@' + domain.lower()


def record(db, oid):
    return db.execute("SELECT * FROM nc_delivery WHERE order_id=?", (oid,)).fetchone()


def owner(db, sid, ts, future=False):
    # A reservation must never block delivery to the previous tenant before handover.
    when = "o.starts>?" if future else "o.starts<=?"
    return db.execute(f"""SELECT o.id FROM nc_orders o LEFT JOIN nc_delivery d ON d.order_id=o.id
                          LEFT JOIN nc_bundle b ON b.id=o.id LEFT JOIN nc_yd_orders y ON y.order_id=coalesce(b.parent,o.id)
                          WHERE o.server_id=? AND o.state='confirmed' AND {when} AND o.ends>?
                          AND (y.order_id IS NOT NULL OR d.status!='stopped') LIMIT 1""", (sid, ts, ts)).fetchone()


def protects(db, sid, now, scope, email):
    if not sid:
        return False
    if db.execute("""SELECT 1 FROM nc_delivery d JOIN nc_orders o ON o.id=d.order_id
                     WHERE o.server_id=? AND d.status='sending'""", (sid,)).fetchone():
        return True
    if email is None:
        return False
    next_slot = scope == 'next'
    if owner(db, sid, now.timestamp(), next_slot):
        col = 'reserved_renter_email' if next_slot else 'renter_email'
        return db.execute(f"SELECT {col} FROM servers WHERE id=?", (sid,)).fetchone()[0] != email
    return False


def latest(db, sid):
    return db.execute("""SELECT id,status,summary,output FROM job_logs
                         WHERE server_id=? ORDER BY id DESC LIMIT 1""", (sid,)).fetchone()


def checked_address(data):
    address = mailbox(data.get('email', ''))
    if data.get('verified') != '1' or address != mailbox(data.get('repeat_email', '')):
        raise Invalid('请核对买家身份并两次填写相同的发货邮箱。')
    return address


def bind(panel, db, order, ts, data):
    """Caller validates payment and owns the write transaction."""
    import nc_orders
    group=nc_orders.members(db,order)
    for part in group:
        result=bind_one(panel,db,part,ts,data)
    return result


def bind_one(panel,db,order,ts,data):
    address = checked_address(data)
    sid, oid = order['server_id'], order['id']
    s = db.execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
    reserved = order['starts'] > ts
    if not s or order['ends'] <= ts or record(db, oid):
        raise Invalid('订单已绑定、已到期或服务器不存在。')
    due = max(ts, order['starts'])
    pending = s['pending_delivery_at']
    log = None if reserved else latest(db, sid)
    if reserved:
        if s['reserved_renter_name'] != order['label'] or s['reserved_renter_email']:
            raise Invalid('请先核对原有预订租户和邮箱，避免重复发货。')
    elif (not s['is_rented'] or s['renter_name'] != order['label'] or s['renter_email']
          or s['delivery_email_sent_at'] or (order['kind'] == 'future' and s['reserved_renter_name'])):
        raise Invalid('当前租户不符，或原发货流程已有记录。请人工核对。')
    elif order['kind'] == 'future' and db.execute(
            'SELECT 1 FROM nc_yd_orders WHERE order_id=?', (oid,)).fetchone():
        # For late email collection require the exact scheduled handover, not merely a renter name.
        key = datetime.fromtimestamp(order['starts'], panel.TIMEZONE).strftime('%Y-%m-%d %H:%M')
        if (not log or log['status'] != 'success' or s['name'] != order['machine']
                or (s['server_group_id'] or 0) != order['gid'] or not db.execute("""
                SELECT 1 FROM task_queue WHERE server_id=? AND log_id=?
                AND status='success' AND trigger_type='scheduled' AND batch_key=?""",
                (sid, log['id'], key)).fetchone()):
            raise Invalid('没有对应本单的成功交接记录，请人工核实。')
        if pending:
            if s['pending_delivery_done'] or s['pending_delivery_batch_key'] != key:
                raise Invalid('交接批次不符，请人工核实。')
            try:
                due = max(due, int(datetime.strptime(pending, '%Y-%m-%d %H:%M:%S')
                                   .replace(tzinfo=panel.TIMEZONE).timestamp()))
            except ValueError:
                raise Invalid('请核对预订交接时间。')
            db.execute("""UPDATE servers SET pending_delivery_done=1,pending_delivery_at='',
                          pending_delivery_batch_key='' WHERE id=?""", (sid,))
    elif pending:
        raise Invalid('原发货流程已有记录，请人工核对。')
    db.execute("""INSERT INTO nc_delivery(order_id,address,masked,message_id,log_id,status,due,updated)
                  VALUES(?,?,?,?,?,?,?,?)""",
               (oid, panel.encrypt_credential(address), mask(address), make_msgid(domain='nc-orders.invalid'),
                log['id'] if log else None, 'waiting' if reserved else 'queued', due, ts))
    return '邮箱已绑定。' + ('等待预订交接和发货延迟。' if reserved else '已加入自动发货队列。')


def mask(address):
    return address[0] + '***@' + address.split('@')[1]


def handover(db, sid, log_id, now, due):
    """Only the successful scheduled reset can release a pre-bound reservation."""
    ts = int(now.timestamp())
    row = db.execute("""SELECT o.id FROM nc_orders o JOIN nc_delivery d ON d.order_id=o.id
                        JOIN servers s ON s.id=o.server_id
                        WHERE o.server_id=? AND o.kind='future' AND o.state='confirmed'
                        AND o.starts<=? AND o.ends>? AND o.label=s.renter_name AND s.is_rented=1
                        AND d.status='waiting'""", (sid, ts, ts)).fetchone()
    if not row:
        return
    db.execute("""UPDATE nc_delivery SET status=CASE WHEN reason='' THEN 'queued' ELSE 'uncertain' END,log_id=?,due=?,updated=?,revision=revision+1
                  WHERE order_id=?""", (log_id, int(due.timestamp()), ts, row['id']))
    db.execute("""UPDATE servers SET pending_delivery_done=1,pending_delivery_at='',
                  pending_delivery_batch_key='' WHERE id=?""", (sid,))


def stop(db, oid, ts):
    d = record(db, oid)
    if d and d['status'] in ('sending','uncertain'):
        raise Invalid('请先核实本次发送结果，再结束订单保护。')
    db.execute("""UPDATE nc_delivery SET status='stopped',updated=?,revision=revision+1,reason='订单保护已结束'
                  WHERE order_id=? AND status!='sent'""", (ts, oid))


def mark_sent(db, order, ts, address, zone, reason):
    db.execute("""UPDATE nc_delivery SET status='sent',sent=?,reason=?,updated=?,revision=revision+1
                  WHERE order_id=?""", (ts, reason, ts, order['id']))
    import nc_orders
    for part in nc_orders.members(db,order):
        stamp_server(db,part,ts,address,zone)


def stamp_server(db,order,ts,address,zone):
    if order['state'] == 'confirmed' and order['starts'] <= ts < order['ends']:
        db.execute("""UPDATE servers SET delivery_email_sent_at=?,renter_email=?
                      WHERE id=? AND is_rented=1 AND renter_name=? AND renter_email IN ('',?)""",
                   (datetime.fromtimestamp(ts, zone).strftime('%Y-%m-%d %H:%M:%S'), address,
                    order['server_id'], order['label'], address))


def manage(panel, db, order, ts, data):
    action, oid = data['action'], order['id']
    if order['state'] != 'confirmed':
        raise Invalid('只有已确认且未结束的订单可安排发货。')
    if action == 'bind':
        return bind(panel, db, order, ts, data)
    d = record(db, oid)
    if not d or str(d['revision']) != data.get('revision'):
        raise Invalid('发货状态已变化，请刷新核对。')
    if action == 'resolve' and d['status'] == 'uncertain' and data.get('checked') == '1':
        if data.get('result') == 'accepted':
            mark_sent(db, order, ts, panel.decrypt_credential(d['address']), panel.TIMEZONE, '管理员核实已接收')
            return '已登记为发货成功，未再次发送。'
        if data.get('result') == 'rejected':
            db.execute("""UPDATE nc_delivery SET status='failed',updated=?,revision=revision+1,
                          reason='管理员已核实未接收，需手动重试' WHERE order_id=?""", (ts, oid))
            return '已登记未接收，请核对后手动重试。'
    if action == 'correct' and d['status'] in ('waiting','queued','failed','retry'):
        address = checked_address(data)
        db.execute("""UPDATE nc_delivery SET address=?,masked=?,revision=revision+1,updated=?
                      WHERE order_id=?""", (panel.encrypt_credential(address), mask(address), ts, oid))
        return '已更正本单邮箱，发货计划保持不变。'
    if action == 'retry' and d['status'] == 'failed' and data.get('checked') == '1':
        import nc_orders
        for part in nc_orders.members(db,order):
            log = latest(db, part['server_id'])
            if not log or (part['kind'] == 'future' and d['log_id'] != log['id']):
                raise Invalid('未找到对应的交接记录，请核对重置任务。')
            db.execute('UPDATE nc_delivery SET log_id=? WHERE order_id=?',(log['id'],part['id']))
        db.execute("""UPDATE nc_delivery SET status='queued',reason='',due=max(due,?),failures=0,
                      updated=?,revision=revision+1 WHERE order_id=?""", (ts, ts, oid))
        return '已重新加入发货队列。'
    raise Invalid('当前状态无法执行此操作，请核对发货记录。')


def smtp_submit(cfg, address, message):
    """Never switch modes or automatically retry once acceptance is ambiguous."""
    client = None
    submitted = False
    try:
        host, port = cfg['smtp_host'].strip(), int(cfg['smtp_port'] or 587)
        context = ssl.create_default_context()
        if port == 465:
            client = smtplib.SMTP_SSL(host, port, timeout=20, context=context)
        else:
            client = smtplib.SMTP(host, port, timeout=20)
            client.starttls(context=context)
        if cfg['smtp_user']:
            client.login(cfg['smtp_user'].strip(), cfg['smtp_password'])
        submitted = True
        client.send_message(message, to_addrs=[address])
        return 'sent', 'SMTP 已接收'
    except smtplib.SMTPRecipientsRefused as exc:
        code = exc.recipients.get(address, (550,))[0]
        return ('retry' if 400 <= code < 500 else 'failed'), f'收件地址被拒绝（{code}）'
    except smtplib.SMTPResponseException as exc:
        return ('retry' if 400 <= exc.smtp_code < 500 else 'failed'), f'SMTP 拒绝（{exc.smtp_code}）'
    except Exception:
        if submitted:
            return 'uncertain', '邮件提交期间连接中断，请核实发件服务记录'
        return 'retry', '无法建立连接，请核对 SMTP、端口和证书'
    finally:
        if client:
            with suppress(Exception):
                client.close()


def prepare(panel, db, order, d):
    sid = order['server_id']
    s = db.execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
    if (not s or not s['is_rented'] or s['renter_name'] != order['label'] or s['name'] != order['machine']
            or (s['server_group_id'] or 0) != order['gid']
            or s['renter_email'] or s['delivery_email_sent_at'] or s['pending_delivery_at']):
        raise Invalid('租户、服务器或发货记录不一致')
    log = latest(db, sid)
    if (not log or log['id'] != d['log_id'] or log['status'] != 'success'
            or panel.has_pt_install_failure(log['output'])):
        raise Invalid('未找到本次对应的成功安装记录，请核对最近任务')
    if db.execute("""SELECT 1 FROM nc_delivery WHERE log_id=? AND order_id<>?
                      AND status IN ('sending','sent','uncertain')""", (log['id'], order['id'])).fetchone():
        raise Invalid('此安装记录已用于其他订单，需重新部署后核查')
    base = log['summary']
    lines = base.splitlines()
    root = panel.decrypt_credential(s['ssh_password'])
    if (len(lines) < 3 or not root or lines[1] != 'IP address: ' + s['ip']
            or lines[2] not in ('Your new root passwort is ' + root, 'Your new root password is ' + root)):
        raise Invalid('安装摘要与当前服务器地址或凭据不匹配')
    address = mailbox(panel.decrypt_credential(d['address']))
    cfg = panel.get_global_config()
    if not cfg['notify_email_enabled'] or not cfg['smtp_host'].strip() or not cfg['smtp_from'].strip():
        raise Invalid('请在原邮件设置中启用通知并配置 SMTP')
    message = EmailMessage()
    message['Subject'] = f"[服务器发货] {s['name']}"
    message['From'] = cfg['smtp_from'].strip()
    message['To'] = address
    message['Message-ID'] = d['message_id']
    message.set_content(panel.monitor.summary(s, base, delivery=True))
    return cfg, address, message


def prepare_group(panel,db,group,ts):
    if len(group)==1:
        return prepare(panel,db,group[0],record(db,group[0]['id']))
    blocks=[]
    for index,part in enumerate(group,1):
        d=record(db,part['id'])
        if not d or d['status'] not in ('queued','retry') or part['state']!='confirmed' or not part['starts']<=ts<part['ends']:
            raise Invalid('合单明细状态异常，整单暂停发货')
        current=prepare(panel,db,part,d)
        if index==1:
            cfg,address,message=current
        elif current[1]!=address:
            raise Invalid('合单收件邮箱不一致')
        end=datetime.fromtimestamp(part['ends'],panel.TIMEZONE)
        blocks.append(f"【{index}/{len(group)}】{part['machine']} · 到期 {end:%Y-%m-%d %H:%M}（北京时间）\n"
                      +current[2].get_content())
    message.replace_header('Subject',f'[服务器发货] 共 {len(group)} 台')
    message.set_content('\n\n'.join(blocks))
    return cfg,address,message


def claim(panel, oid, ts, console_rev=None):
    with closing(panel.get_conn()) as db, db:
        db.execute('BEGIN IMMEDIATE')
        if console_rev is not None and panel.nc_console.state(db)['rev'] != console_rev:
            return
        d = record(db, oid)
        if not d or d['status'] not in ('queued', 'retry') or d['due'] > ts:
            return
        o = db.execute("SELECT * FROM nc_orders WHERE id=?", (oid,)).fetchone()
        if not o or o['state'] != 'confirmed' or not o['starts'] <= ts < o['ends']:
            db.execute("""UPDATE nc_delivery SET status='stopped',reason='订单未生效或已到期',
                          updated=?,revision=revision+1 WHERE order_id=?""", (ts, oid))
            return
        if db.execute("SELECT 1 FROM nc_yd_orders WHERE order_id=? AND payment!='paid'", (oid,)).fetchone():
            db.execute("""UPDATE nc_delivery SET status='stopped',reason='平台付款状态需核实',
                          updated=?,revision=revision+1 WHERE order_id=?""", (ts, oid))
            return
        import nc_orders
        group=nc_orders.members(db,o)
        if any(db.execute("""SELECT 1 FROM task_queue WHERE server_id=? AND status IN ('queued','running','retrying')
                         UNION ALL SELECT 1 FROM monitor_tasks WHERE server_id=? AND status IN ('queued','running','retrying')
                         LIMIT 1""", (part["server_id"],)*2).fetchone() for part in group):
            db.execute("""UPDATE nc_delivery SET due=?,reason='等待服务器任务结束' WHERE order_id=?""", (ts+60, oid))
            return
        try:
            bundle = prepare_group(panel,db,group,ts)
        except Exception as exc:
            reason = str(exc) if isinstance(exc, Invalid) else '无法生成发货邮件，请核对配置和加密密钥'
            db.execute("""UPDATE nc_delivery SET status='failed',reason=?,updated=?,revision=revision+1
                          WHERE order_id=?""", (reason, ts, oid))
            return
        db.execute("""UPDATE nc_delivery SET status='sending',attempts=attempts+1,updated=?,
                      revision=revision+1,reason='' WHERE order_id=?""", (ts, oid))
        return d['revision'] + 1, bundle


def finish(panel, oid, revision, ts, result, address):
    status, reason = result
    with closing(panel.get_conn()) as db, db:
        db.execute('BEGIN IMMEDIATE')
        d = record(db, oid)
        if d['status'] != 'sending' or d['revision'] != revision:
            return
        o = db.execute("SELECT * FROM nc_orders WHERE id=?", (oid,)).fetchone()
        if status == 'sent':
            mark_sent(db, o, ts, address, panel.TIMEZONE, reason)
        else:
            due = ts
            if status == 'retry' and db.execute(
                    "SELECT 1 FROM nc_yd_orders WHERE order_id=? AND payment IN ('refunded','paid_review')", (oid,)).fetchone():
                status, reason = 'stopped', '订单已退款或待核实，取消重试'
            if status == 'retry':
                if d['failures'] < len(DELAYS):
                    due += DELAYS[d['failures']]
                    if due >= o['ends']:
                        status, reason = 'stopped', '重试时间已超过租期'
                else:
                    status, reason = 'failed', '已达到重试上限。' + reason
            db.execute("""UPDATE nc_delivery SET status=?,reason=?,due=?,updated=?,revision=revision+1,
                          failures=failures+1 WHERE order_id=?""", (status, reason, due, ts, oid))
        db.execute("""INSERT INTO email_history(category,recipient,subject,status,error_message,body_text,created_at)
                      VALUES('order_delivery',?,?,?,?,'',?)""",
                   (d['masked'], f'订单 #{oid} 发货', 'success' if status == 'sent' else status,
                    '' if status == 'sent' else reason,
                    datetime.fromtimestamp(ts, panel.TIMEZONE).strftime('%Y-%m-%d %H:%M:%S')))


def run(panel, now=None):
    def timestamp():
        return int((now or datetime.now(panel.TIMEZONE)).timestamp())
    ts = timestamp()
    with closing(panel.get_conn()) as db, db:
        # Lost workers may already have submitted DATA. Never reclaim their mail automatically.
        db.execute("""UPDATE nc_delivery SET status='uncertain',updated=?,revision=revision+1,
                      reason='发送进程中断或超时，请核实发件服务记录'
                      WHERE status='sending' AND updated<=?""", (ts, ts-600))
        db.execute("""UPDATE nc_delivery SET status='stopped',updated=?,revision=revision+1,reason='订单已结束'
                      WHERE status IN ('waiting','queued','retry','failed') AND order_id IN
                      (SELECT id FROM nc_orders WHERE state!='confirmed' OR ends<=?)""", (ts, ts))
        console_rev = panel.nc_console.state(db)['rev']
        due = db.execute("""SELECT order_id FROM nc_delivery WHERE status IN ('queued','retry')
                            AND NOT EXISTS (SELECT 1 FROM nc_bundle b WHERE b.id=nc_delivery.order_id AND b.id!=b.parent)
                            AND due<=? ORDER BY due,order_id LIMIT 10""", (ts,)).fetchall()
    for (oid,) in due:
        if not panel.nc_console.before_delivery(panel, oid):
            # Rotate blocked rows out of the first batch without consuming an SMTP attempt.
            with closing(panel.get_conn()) as db, db:
                db.execute("""UPDATE nc_delivery SET due=?,reason='等待店铺启用或平台复核'
                              WHERE order_id=? AND due<=? AND status IN ('queued','retry')""",
                           (timestamp()+60, oid, ts))
            continue
        task = claim(panel, oid, timestamp(), console_rev)
        if task:
            revision, bundle = task
            result = smtp_submit(*bundle)
            finish(panel, oid, revision, timestamp(), result, bundle[1])


def backup(db):
    return [dict(r) for r in db.execute("SELECT * FROM nc_delivery ORDER BY order_id")]


def restore(db, data):
    current = backup(db)
    if current:
        if data != current or any(d['status'] == 'sending' for d in current):
            raise Invalid('备份中的发货记录有差异或正在发送，请勿覆盖。')
        return
    if not isinstance(data, list):
        raise Invalid('发货备份格式错误。')
    cols = [r[1] for r in db.execute("PRAGMA table_info(nc_delivery)")]
    for raw in data:
        if not isinstance(raw, dict) or set(raw) != set(cols):
            raise Invalid('发货备份字段不完整。')
        row = dict(raw)
        if row['status'] not in ('sent','stopped'):
            # Restoring an older snapshot cannot prove that mail wasn't subsequently accepted.
            if row['status'] != 'waiting':
                row['status'] = 'uncertain'
            row['reason'] = '备份恢复，请先核实是否发过邮件'
            row['revision'] += 1
        db.execute(f"INSERT INTO nc_delivery VALUES({','.join('?' for _ in cols)})", tuple(row[k] for k in cols))
    if db.execute('PRAGMA foreign_key_check(nc_delivery)').fetchone():
        raise Invalid('发货记录缺少对应订单。')
