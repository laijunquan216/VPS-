from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from queue import Queue
import smtplib
import threading
import unittest
from unittest.mock import patch

import nc_delivery as mail
import nc_orders as orders
from test_nc_sales import SalesFixture


class DeliveryTests(SalesFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.sid = self.add()
        self.email = 'buyer+1@example.org'
        self.contact = dict(email=self.email, repeat_email=self.email, verified='1')
        self.a.init_db()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_email=''")
            db.execute("""UPDATE global_config SET notify_email_enabled=1, smtp_host='smtp.invalid',
                         smtp_from='panel@example.org',smtp_port=587,auto_delivery_delay_minutes=20""")
            db.execute("UPDATE monitor_settings SET delivery_template='{名称} {IP} {root密码}'")
        self.base = self.a.extract_summary(self.a.get_server(1), '安装完成')
        self.log = self.a.save_log(1, 'success', self.base, '安装完成')
        self.mock(orders, 'clock', side_effect=lambda panel: self.now)
        self.smtp = self.mock(smtplib, 'SMTP').return_value
        self.ssl = self.mock(smtplib, 'SMTP_SSL').return_value
        self.send = self.smtp.send_message
        self.path = '/sales/orders'

    def mock(self, obj, key, **kw):
        mock = patch.object(obj, key, **kw)
        self.addCleanup(mock.stop)
        return mock.start()

    def create(self, future=False, bind=True):
        with self.a.monitor.db() as db:
            if future:
                db.execute("UPDATE servers SET is_rented=1,renter_name='old',renter_email='prev@example.org'")
            slot = next(iter(orders.options(self.a, db, self.now)))
        self.act('create', channel='闲鱼', shop='NC', number='111', buyer='buyer007', slot=slot)
        self.act('confirm', paid='1', **(self.contact if bind else {}))

    def act(self, action, **kwargs):
        return orders.change(self.a, dict(action=action, id='1', **kwargs))

    def get(self):
        with self.a.monitor.db() as db:
            return dict(mail.record(db, 1))

    def run_at(self, seconds=0):
        self.now += timedelta(seconds=seconds)
        mail.run(self.a, self.now)

    def test_invalid_confirmation_rolls_back_and_admin_bind(self):
        with self.a.monitor.db() as db:
            slot = next(iter(orders.options(self.a, db, self.now)))
        self.act('create', channel='闲鱼', shop='NC', number='111', buyer='buyer007', slot=slot)
        for bad in ('a@b', 'a,b@example.org', 'b@example.org\nBcc:a@example.org', 'a..b@example.org', 'x@-x.com'):
            with self.assertRaises(mail.Invalid):
                self.act('confirm', paid='1', email=bad, repeat_email=bad, verified='1')
        with self.assertRaises(mail.Invalid):
            self.act('confirm', paid='1', email=self.email, repeat_email='other@example.org', verified='1')
        self.assertFalse(self.a.get_server(1)['is_rented'])
        self.act('confirm', paid='1')
        form = dict(action='bind', id='1', **self.contact)
        self.assertEqual(self.client.post(self.path, data=form).status_code, 403)
        self.assertEqual(self.a.public_app.test_client().get(self.path).status_code, 404)
        self.assertEqual(self.client.post(self.path, data=dict(form, _csrf=self.token)).status_code, 303)
        self.assertNotIn(self.email, self.get()['address'])
        view = self.client.get(self.path+'?mail=queued').text
        self.assertNotIn(self.email, view)
        self.assertIn('b***@example.org', view)
        with self.assertRaises(mail.Invalid):
            self.act('bind', **self.contact)

    def test_smtp_success_once_template_and_legacy_guards(self):
        self.create()
        self.run_at()
        self.a.init_db()
        self.run_at(86400)
        self.assertEqual(self.get()['status'], 'sent')
        self.send.assert_called_once()
        self.smtp.starttls.assert_called_once()
        self.assertEqual(self.send.call_args.kwargs['to_addrs'], [self.email])
        self.assertEqual(self.send.call_args.args[0].get_content().strip(),
                         self.a.get_server(1)['name'] + ' 192.0.2.1 secret-password')
        self.assertEqual(self.a.get_server(1)['renter_email'], self.email)
        self.assertTrue(self.a.get_server(1)['delivery_email_sent_at'])
        history = self.a.list_email_history()[0]
        self.assertEqual(history['body_text'], '')
        self.assertNotIn(self.email, history['recipient'])
        with patch.object(self.a, 'send_email_to_recipient') as manual:
            r = self.client.post('/servers/1/send-delivery-email', data={'_csrf': self.token})
            self.assertEqual(r.location, self.path)
            with self.a.monitor.db() as db:
                db.execute("UPDATE servers SET pending_delivery_at='2001-01-01 00:00:00',pending_delivery_done=0")
            self.a.run_scheduled_auto_delivery(self.now)
            manual.assert_not_called()
        with self.assertRaises(mail.Invalid):
            self.act('retry', checked='1', revision=str(self.get()['revision']))

    def test_concurrent_claim_and_repeated_submission(self):
        self.create()
        barrier = threading.Barrier(8)

        def submit(_):
            barrier.wait(timeout=5)
            mail.run(self.a, self.now)
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(submit, range(8)))
        self.send.assert_called_once()
        self.assertEqual(self.get()['attempts'], 1)

    def test_definite_rejections_backoff_manual_retry(self):
        self.create()
        self.send.side_effect = smtplib.SMTPDataError(451, b'temporary')
        for delay in (60, 300, 900):
            self.run_at()
            d = self.get()
            self.assertEqual(d['status'], 'retry')
            self.assertEqual(d['due'], self.now.timestamp()+delay)
            self.run_at(delay-1)
            self.assertEqual(self.get()['attempts'], d['attempts'])
            self.now += timedelta(seconds=1)
        self.run_at()
        self.run_at(3600)
        self.assertEqual(self.send.call_count, 4)
        self.assertEqual(self.get()['status'], 'failed')
        self.send.side_effect = None
        revision = str(self.get()['revision'])
        self.act('retry', revision=revision, checked='1')
        with self.assertRaises(mail.Invalid):
            self.act('retry', revision=revision, checked='1')
        self.run_at()
        self.assertEqual(self.get()['status'], 'sent')
        self.assertEqual(len({str(c.args[0]['Message-ID']) for c in self.send.call_args_list}), 1)

    def test_uncertain_requires_resolution_no_fallback(self):
        self.create()
        self.send.side_effect = smtplib.SMTPServerDisconnected('unknown')
        self.run_at()
        self.run_at(7200)
        self.send.assert_called_once()
        self.ssl.send_message.assert_not_called()
        self.assertEqual(self.get()['status'], 'uncertain')
        with self.assertRaises(mail.Invalid):
            self.act('close', ack='1')
        self.act('resolve', revision=str(self.get()['revision']), checked='1', result='accepted')
        self.run_at()
        self.assertEqual(self.get()['status'], 'sent')
        self.send.assert_called_once()

    def test_crash_recovery_never_resends_automatically(self):
        self.create()
        self.assertTrue(mail.claim(self.a, 1, int(self.now.timestamp())))
        self.run_at(600)
        self.send.assert_not_called()
        self.assertEqual(self.get()['status'], 'uncertain')
        self.act('resolve', revision=str(self.get()['revision']), result='rejected', checked='1')
        self.run_at()
        self.send.assert_not_called()
        self.assertEqual(self.get()['status'], 'failed')

    def test_permanent_error_correction_and_tls(self):
        self.create()
        with self.a.monitor.db() as db:
            db.execute("UPDATE global_config SET smtp_port=465")
        self.ssl.send_message.side_effect = smtplib.SMTPRecipientsRefused({self.email:(550,b'bad')})
        self.run_at()
        self.assertEqual(self.get()['status'], 'failed')
        self.act('correct', revision=str(self.get()['revision']), email='new@example.org',
                 repeat_email='new@example.org', verified='1')
        self.ssl.send_message.side_effect = None
        self.act('retry', revision=str(self.get()['revision']), checked='1')
        self.run_at()
        self.assertEqual(self.ssl.send_message.call_args.kwargs['to_addrs'], ['new@example.org'])
        self.send.assert_not_called()

    def test_closed_and_stale_tasks(self):
        self.create()
        self.act('close', ack='1')
        self.run_at()
        self.send.assert_not_called()
        self.assertEqual(self.get()['status'], 'stopped')

    def test_expired_order(self):
        self.create()
        self.run_at(35*86400)
        self.send.assert_not_called()
        self.assertEqual(self.get()['status'], 'stopped')

    def test_invalid_log_and_changed_tenant(self):
        self.create()
        self.a.save_log(1, 'failed', 'failure', 'wrong')
        self.run_at()
        self.assertEqual(self.get()['status'], 'failed')
        self.a.save_log(1, 'success', self.base, '安装完成')
        self.act('retry', revision=str(self.get()['revision']), checked='1')
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_name='different'")
        self.run_at()
        self.send.assert_not_called()
        self.assertEqual(self.get()['status'], 'failed')

    def test_reservation_waits_for_real_worker_handoff(self):
        self.create(future=True)
        self.run_at()
        self.assertEqual(self.get()['status'], 'waiting')
        self.assertEqual(self.a.get_server(1)['renter_email'], 'prev@example.org')
        self.now = datetime(2027,1,26,1,1,tzinfo=self.a.TIMEZONE)
        self.run_at()
        self.send.assert_not_called()
        q = Queue()
        with patch.object(self.a, 'TASK_QUEUE', q), patch.object(self.a, 'datetime', wraps=datetime) as dt:
            dt.now.return_value = self.now
            log = self.a.save_log(1, 'queued', '', '')
            self.a.enqueue_task(self.a.get_server(1), log, trigger_type='scheduled')
            def reset(row, log_id, **kw):
                self.a.update_log(log_id, 'success', self.base, '安装完成')
            with patch.object(self.a, 'run_remote', side_effect=reset), patch.object(q, 'get', side_effect=[q.get_nowait(), StopIteration]):
                with self.assertRaises(StopIteration):
                    self.a.task_worker_loop()
        self.assertEqual(self.get()['log_id'], log)
        self.assertEqual(self.a.get_server(1)['pending_delivery_at'], '')
        self.run_at(1199)
        self.send.assert_not_called()
        self.run_at(1)
        self.send.assert_called_once()
        self.assertEqual(self.a.get_server(1)['renter_email'], self.email)

    def test_backup_and_pre_delivery_snapshot_never_replays(self):
        self.create()
        payload = self.a.export_backup_payload()
        self.assertNotIn(self.email, str(payload['sales_delivery']))
        with self.a.monitor.db() as db:
            db.execute('DELETE FROM nc_delivery')
        self.a.restore_backup_payload(payload)
        self.run_at()
        self.assertEqual(self.get()['status'], 'uncertain')
        self.send.assert_not_called()
        with self.assertRaises(mail.Invalid):
            self.a.restore_backup_payload(payload)

    def test_missing_config_and_non_order_legacy(self):
        self.create(bind=False)
        self.run_at()
        self.send.assert_not_called()
        self.act('bind', **self.contact)
        with self.a.monitor.db() as db:
            db.execute('UPDATE global_config SET notify_email_enabled=0')
        self.run_at()
        self.assertEqual(self.get()['status'], 'failed')
        self.send.assert_not_called()

    def test_monitor_wait_and_idempotent_original_edit(self):
        self.create()
        with self.a.monitor.db() as db:
            db.execute("INSERT INTO monitor_tasks(server_id,status) VALUES(1,'running')")
        self.run_at()
        self.assertEqual(self.get()['attempts'], 0)
        self.send.assert_not_called()
        with self.a.monitor.db() as db:
            db.execute("UPDATE monitor_tasks SET status='success'")
        self.run_at(60)
        self.send.assert_called_once()
        s = self.a.get_server(1)
        for value in (self.email, 'unrelated@example.org'):
            res = self.client.post('/servers/1/renter', data=dict(_csrf=self.token, renter_name=s['renter_name'],
                                                                   renter_email=value))
            self.assertEqual(res.location, self.path)
        self.assertEqual(self.a.get_server(1)['delivery_email_sent_at'], s['delivery_email_sent_at'])
        self.assertEqual(self.a.get_server(1)['renter_email'], self.email)

    def test_stale_credentials_and_duplicate_log_blocked(self):
        self.create()
        self.a.update_server_password(1, 'rotated')
        self.run_at()
        self.send.assert_not_called()
        self.assertEqual(self.get()['status'], 'failed')
        self.a.update_server_password(1, 'secret-password')
        self.act('retry', revision=str(self.get()['revision']), checked='1')
        self.run_at()
        self.send.assert_called_once()
        self.act('close', ack='1')
        self.client.post('/servers/1/toggle-rent', data={'_csrf': self.token})
        with self.a.monitor.db() as db:
            slot = next(iter(orders.options(self.a, db, self.now)))
        self.act('create', channel='闲鱼', shop='NC', number='112', buyer='buyer008', slot=slot)
        orders.change(self.a, dict(action='confirm', id='2', paid='1', **self.contact))
        self.run_at()
        self.send.assert_called_once()
        with self.a.monitor.db() as db:
            self.assertEqual(mail.record(db, 2)['status'], 'failed')

    def test_sent_backup_restore_and_scheduler(self):
        self.create()
        self.run_at()
        payload = self.a.export_backup_payload()
        with self.a.monitor.db() as db:
            db.execute('DELETE FROM nc_delivery')
            db.execute('DELETE FROM nc_orders')
            db.execute('DELETE FROM nc_customers')
        self.a.restore_backup_payload(payload)
        self.run_at()
        self.assertEqual(self.get()['status'], 'sent')
        self.send.assert_called_once()
        with patch.object(self.a.BackgroundScheduler, 'start'):
            jobs = self.a.start_scheduler().get_jobs()
            self.assertEqual(len([j for j in jobs if j.func == mail.run and j.executor=='orders']), 1)
            self.assertIn(self.a.check_lightweight_scheduled_jobs, [j.func for j in jobs])
