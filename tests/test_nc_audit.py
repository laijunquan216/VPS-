"""Offline release regressions. Uses temporary SQLite databases and a fake SMTP submission."""
from contextlib import closing
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
from queue import Queue
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import nc_assistant
import nc_console
import nc_delivery as mail
import nc_ops
import nc_orders
import nc_support
from scripts import panel_maintenance as maintenance
from test_nc_ydisks import YdisksFixture


class AuditTests(YdisksFixture, unittest.TestCase):
    def test_protected_reset_and_no_duplicate_tasks(self):
        self.call('orders', self.order)
        for trigger in ('manual','apireinstall','binreinstall:debian12','scheduled'):
            self.assertFalse(self.a.run_for_server(1,trigger)[0])
        with self.a.monitor.db() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM job_logs').fetchone()[0],1)
            self.assertEqual(db.execute('SELECT count(*) FROM task_queue').fetchone()[0],0)
        self.call('payment',self.paid)
        self.assertFalse(self.a.run_for_server(1)[0])
        with self.a.monitor.db() as db:
            self.assertTrue(mail.owner(db,1,self.now.timestamp()))
        sid = self.add()
        with patch.object(self.a,'TASK_QUEUE',Queue()) as queue:
            self.assertTrue(self.a.run_for_server(sid)[0])
            self.assertFalse(self.a.run_for_server(sid)[0])
            self.assertEqual(queue.qsize(),1)

    def test_worker_rechecks_paid_lease(self):
        self.queue()
        q = Queue()
        with patch.object(self.a,'TASK_QUEUE',q), patch.object(self.a,'datetime',wraps=datetime) as dt:
            dt.now.return_value = self.now
            log = self.a.save_log(1,'queued','','')
            self.a.enqueue_task(self.a.get_server(1),log)
            with patch.object(q,'get',side_effect=[q.get_nowait(),StopIteration]), patch.object(self.a,'run_remote') as run:
                with self.assertRaises(StopIteration):
                    self.a.task_worker_loop()
                run.assert_not_called()
        with self.a.monitor.db() as db:
            self.assertEqual(db.execute('SELECT status FROM task_queue').fetchone()[0],'failed')

    def activate(self, online=False):
        cfg = dict(cookie_id='shop1', flags={'process_orders': True}, check_online=online)
        with self.a.monitor.db() as db:
            db.execute('UPDATE nc_console SET active=1,settings=?',(json.dumps(cfg),))
            rev = nc_console.state(db)['rev']
        call = nc_console.local_port(self.a,'shop1',rev,True)
        for action, data in [('orders',self.order),('payment',self.paid),('email',self.address)]:
            self.assertTrue(call('POST','/'+action,data)['ok'])

    def test_pause_defers_and_resume_only_once(self):
        self.activate()
        with self.a.monitor.db() as db:
            nc_console.pause(db)
        mail.run(self.a,self.now)
        self.send.assert_not_called()
        with self.a.monitor.db() as db:
            d = mail.record(db,1)
            self.assertEqual((d['status'],d['attempts'],d['due']),('queued',0,self.now.timestamp()+60))
            self.assertEqual(next(nc_ops.orders(db,int(self.now.timestamp())))['code'],'gate_wait')
            cfg=dict(cookie_id='shop1',origin='https://store.example.invalid',flags=dict(process_orders=True),
                     bindings=[dict(item_id='item1',sku=self.sku,amount_cents=7200)])
            db.execute('UPDATE nc_console SET active=1,settings=?,started=?,secret=?',(json.dumps(cfg),self.now.isoformat(),self.a.encrypt_credential('fake')))
        self.now += timedelta(minutes=1)
        detail=dict(order_id='001',buyer_id='u1',cookie_id='shop1',item_id='item1',quantity='1',
                    amount='72',status='pending_ship',order_status='pending_ship')
        with patch.object(nc_console,'Client') as client:
            client.return_value.return_value=dict(success=True,data=detail)
            mail.run(self.a,self.now)
            mail.run(self.a,self.now)
            client.return_value.assert_called_once_with('GET','/orders/001')
        self.send.assert_called_once()

    def test_ten_blocked_messages_do_not_starve_next(self):
        for i in range(11):
            if i:
                self.add()
                with self.a.monitor.db() as db:
                    db.execute("UPDATE servers SET renter_email='' WHERE id=?", (i+1,))
                self.a.save_log(i+1,'success',self.a.extract_summary(self.a.get_server(i+1),'完成'),'完成')
            for action, data in [('orders',self.order),('payment',self.paid),('email',self.address)]:
                self.call(action,dict(data,order_no=str(i)))
        with patch.object(nc_console,'before_delivery',side_effect=lambda panel,oid: oid==11):
            mail.run(self.a,self.now)
            self.send.assert_not_called()
            mail.run(self.a,self.now+timedelta(seconds=60))
        self.send.assert_called_once()
        with self.a.monitor.db() as db:
            self.assertEqual(mail.record(db,11)['status'],'sent')
            self.assertEqual(mail.record(db,1)['attempts'],0)

    def test_no_downgrade_after_switch_or_restore(self):
        self.activate(True)
        payload = self.a.export_backup_payload()
        self.assertEqual(payload['sales_ydisks'][0]['online'],1)
        self.a.restore_backup_payload(payload)
        self.assertFalse(nc_console.before_delivery(self.a,1))
        for shop, online in [('other',True),('shop1',False)]:
            cfg = dict(cookie_id=shop, flags={'process_orders': True}, check_online=online)
            with self.a.monitor.db() as db:
                db.execute('UPDATE nc_console SET active=1,settings=?',(json.dumps(cfg),))
            with patch.object(nc_console.Client,'__call__') as remote:
                self.assertFalse(nc_console.before_delivery(self.a,1))
                remote.assert_not_called()

    def test_upgrade_from_old_shop(self):
        self.activate(True)
        with self.a.monitor.db() as db:
            db.execute('DROP TABLE nc_console_gate')
        self.a.init_db()
        self.a.init_db()
        with self.a.monitor.db() as db:
            self.assertEqual(db.execute('SELECT online FROM nc_console_gate').fetchall()[0][0],1)

    def test_pause_during_platform_read(self):
        self.activate()
        def interrupt(panel, oid):
            with panel.monitor.db() as db:
                nc_console.pause(db)
            return True
        with patch.object(nc_console,'before_delivery',side_effect=interrupt):
            mail.run(self.a,self.now)
        self.send.assert_not_called()

    def test_group_must_match_at_send(self):
        self.queue()
        with self.a.monitor.db() as db:
            db.execute('UPDATE servers SET server_group_id=2')
        mail.run(self.a,self.now)
        self.send.assert_not_called()
        with self.a.monitor.db() as db:
            self.assertEqual(mail.record(db,1)['status'],'failed')

    def test_late_mail_after_verified_handover(self):
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET is_rented=1,auto_reset=1,renter_name='old'")
        sku = self.call('inventory')['items'][0]['sku']
        self.call('orders',dict(self.order,sku=sku))
        self.call('payment',self.paid)
        self.now = datetime(2027,1,26,1,1,tzinfo=self.a.TIMEZONE)
        key = '2027-01-26 01:00'
        due = self.now + timedelta(minutes=30)
        with self.a.monitor.db() as db:
            self.assertTrue(nc_orders.reset_blocked(db,1,self.now,'scheduled','2027-01-26 00:59'))
            self.assertFalse(nc_orders.reset_blocked(db,1,self.now,'scheduled',key))
            db.execute("""UPDATE servers SET renter_name=reserved_renter_name,reserved_renter_name='',
                          pending_delivery_at=?,pending_delivery_done=0,pending_delivery_batch_key=?""",
                       (due.strftime('%Y-%m-%d %H:%M:%S'),key))
        self.call('email',self.address,409)
        with self.a.monitor.db() as db:
            self.a._insert_reset(db,self.a.get_server(1),1,'scheduled',key)
            db.execute("UPDATE task_queue SET status='success'")
        self.call('email',self.address)
        mail.run(self.a,self.now)
        self.send.assert_not_called()
        self.assertEqual(self.a.get_server(1)['pending_delivery_at'],'')
        mail.run(self.a,due)
        self.send.assert_called_once()

    def test_private_model_input_and_bound_price(self):
        with patch.object(nc_support,'endpoint') as network:
            for q in ('123 456','私钥 abcd','Bearer sample','2001:db8::1','123456'):
                self.assertIsNone(nc_support.classify(self.a,q,{}))
            network.assert_not_called()
        cfg = dict(bindings=[dict(item_id='i',sku=self.sku,amount_cents=7200)])
        with self.a.monitor.db() as db:
            def ask(q):
                return nc_assistant.reply(self.a,db,cfg,'i',q)['text']
            self.assertIn('72.00', ask('RS1000 G9.5价格'))
            self.assertNotIn('72.00', ask('RS1000 G9价格'))
            self.assertNotIn('72.00', ask('RS1000 G95价格'))
            self.assertNotIn('72.00', ask('123456 现货'))
        self.assertFalse(nc_support.CREDENTIAL.search('2027-01-26 有货吗'))


class MaintenanceTests(unittest.TestCase):
    def test_offline_snapshot_and_restore(self):
        with tempfile.TemporaryDirectory() as temp:
            src = Path(temp)/'panel'
            src.mkdir()
            (src/'.env').write_text('VPS_PANEL_DB=panel.db\n')
            dst = Path(temp)/'snapshot'
            with closing(sqlite3.connect(src/'panel.db')) as db, db:
                db.execute('CREATE TABLE test(id INTEGER)')
                db.execute('INSERT INTO test VALUES(42)')
            with patch.object(maintenance,'stopped',side_effect=SystemExit):
                with self.assertRaises(SystemExit):
                    maintenance.snapshot(src,dst)
            self.assertFalse(dst.exists())
            with patch.object(maintenance,'stopped'):
                maintenance.snapshot(src,dst)
                with self.assertRaises(SystemExit):
                    maintenance.snapshot(src,dst)
                maintenance.snapshot(dst,Path(temp)/'restored')
            self.assertEqual(dst.stat().st_mode & 0o777,0o700)
            with closing(sqlite3.connect(Path(temp)/'restored'/'panel.db')) as db:
                self.assertEqual(db.execute('SELECT id FROM test').fetchone()[0],42)

    def test_preserve_custom_env_and_reject_key_change(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ,{},clear=True):
            root = Path(temp)
            env, tmp = root/'.env',root/'draft'
            env.write_text('NC_OPS_BOT_TOKEN=a=b\nPANEL_PORT=1234\nVPS_PANEL_DB=db\nPANEL_CREDENTIAL_KEY=original\n')
            (root/'db').touch()
            tmp.write_text('PANEL_PORT=5000\nPANEL_HOST=127.0.0.1\nVPS_PANEL_DB=panel.db\nPANEL_CREDENTIAL_KEY=original\n')
            maintenance.merge(root,tmp)
            self.assertEqual(maintenance.values(env),dict(NC_OPS_BOT_TOKEN='a=b',PANEL_PORT='1234',
                PANEL_HOST='127.0.0.1',VPS_PANEL_DB='db',PANEL_CREDENTIAL_KEY='original'))
            self.assertEqual(env.stat().st_mode & 0o777,0o600)
            with patch.dict(os.environ,PANEL_CREDENTIAL_KEY='changed'):
                with self.assertRaises(SystemExit):
                    maintenance.check_key(root)
            env.write_text('VPS_PANEL_DB=db\n')
            with self.assertRaises(SystemExit):
                maintenance.check_key(root)

    def test_check_only_does_not_install(self):
        with tempfile.TemporaryDirectory() as temp:
            env = dict(os.environ,APP_DIR=temp,PYTHON_BIN=sys.executable)
            src = Path(__file__).resolve().parents[1]
            result = subprocess.run(['bash',str(src/'install_panel.sh'),'--check'],env=env,
                                    cwd=temp, capture_output=True, text=True,timeout=60)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertFalse(list(Path(temp).iterdir()))
