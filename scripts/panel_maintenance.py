"""Offline NC release checks. Never launch the scheduler or contact a shop."""
import argparse
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing


def values(path):
    out = {}
    if path.exists():
        for line in path.read_text(encoding='utf-8').splitlines():
            key, sep, value = line.partition('=')
            if sep and re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', key.strip()):
                out[key.strip()] = value.strip().strip('"\'')
    return out


def check_key(root):
    cfg = values(root / '.env')
    db = root / cfg.get('VPS_PANEL_DB', 'panel.db')
    key = cfg.get('PANEL_CREDENTIAL_KEY', '')
    if key and ('PANEL_CREDENTIAL_KEY=' + key) not in (root / '.env').read_text(encoding='utf-8').splitlines():
        raise SystemExit('请先将凭据密钥整理为单行 PANEL_CREDENTIAL_KEY=原值，勿更换密钥。')
    if db.exists() or Path(str(db) + '.sales').exists():
        if not key and not os.getenv('PANEL_CREDENTIAL_KEY'):
            raise SystemExit('已有数据库但缺少凭据密钥。请先恢复原 .env 或提供原密钥。')
        if key and os.getenv('PANEL_CREDENTIAL_KEY', key) != key:
            raise SystemExit('升级不能替换现有凭据密钥，请核对环境变量。')


def merge(root, temp):
    # Keep custom systemd EnvironmentFile entries byte-for-byte, without shell evaluation.
    env = root / '.env'
    old = env.read_text(encoding='utf-8').splitlines() if env.exists() else []
    keys = values(env)
    defaults = values(temp)
    if keys.get('PANEL_CREDENTIAL_KEY') and defaults.get('PANEL_CREDENTIAL_KEY') != keys['PANEL_CREDENTIAL_KEY']:
        raise SystemExit('凭据密钥发生变化，未替换配置。')
    replace = {'FLASK_SECRET', 'PANEL_CREDENTIAL_KEY'} | {k for k in defaults if os.getenv(k)}
    replace.discard('VPS_PANEL_DB')
    lines = [line for line in old if line.partition('=')[0].strip() not in replace]
    if old:
        lines.extend(f'{k}={v}' for k,v in defaults.items() if k in replace or k not in keys)
        temp.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    temp.chmod(0o600)
    os.replace(temp, env)


def inspect_db(db):
    with closing(sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True)) as conn:
        if conn.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
            raise SystemExit('SQLite 校验失败，请核实备份。')


def check():
    from cryptography.fernet import Fernet
    src = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(src))
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        os.environ.clear()
        os.environ.update(FLASK_SECRET=secrets.token_hex(32), VPS_PANEL_DB=str(Path(tmp)/'panel.db'),
                          PANEL_CREDENTIAL_KEY=Fernet.generate_key().decode())
        import app
        from tenant_guides import guide_pictures, seed
        from tenant_portal import references
        from PIL import Image
        from io import BytesIO
        app._write_initial_admin_password = lambda *a, **kw: None
        app.init_db()
        app.init_db()
        inspect_db(Path(app.DB_PATH))
        for name in app.app.jinja_env.list_templates():
            app.app.jinja_env.get_template(name)
        keys = references(seed()['pages'])
        for key, raw in guide_pictures(keys.copy()):
            with Image.open(BytesIO(raw), formats=['WEBP']) as picture:
                picture.load()
            keys.remove(key)
        if keys:
            raise SystemExit('缺少教程图片')
        os.chdir(src)
    print('通过：临时数据库初始化与重复升级、SQLite、模板、教程图片。未启动服务。')


def stopped():
    status = subprocess.run(['systemctl', 'show', 'vps-panel.service', '-p', 'ActiveState', '--value'],
                            capture_output=True, text=True)
    if status.returncode or status.stdout.strip() not in ('inactive', 'failed'):
        raise SystemExit('面板仍在运行或无法确认已停止，请先停服。')


def snapshot(root, target):
    root = root.resolve()
    target = target.resolve()
    if target.exists() or root in target.parents or not (root / '.env').is_file():
        raise SystemExit('需提供有效安装目录及其外部不存在的备份路径。')
    db = (root / values(root / '.env').get('VPS_PANEL_DB', 'panel.db')).absolute()
    if (root / '.env').is_symlink() or db != db.resolve() or root not in db.parents or not db.is_file():
        raise SystemExit('主库不在安装目录内，请单独备份整套自定义路径。')
    stopped()
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        copy = Path(tmp) / 'panel'
        shutil.copytree(root, copy, symlinks=True)
        copy.chmod(0o700)
        main = copy / db.relative_to(root)
        for path in main.parent.iterdir():
            if (path.name in (main.name,main.name+'.guides',main.name+'.sales')
                    or re.fullmatch(re.escape(main.name) + r'\.yd-[a-f0-9]{24}',path.name)):
                if path.is_symlink() or not path.is_file() or not path.stat().st_size:
                    raise SystemExit('数据库副本异常，请核对。')
                inspect_db(path)
        stopped()
        copy.rename(target)
    print('安装目录快照校验通过。请另存 systemd、更新脚本及外部路径。')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['check','snapshot','key','merge'])
    parser.add_argument('root', type=Path)
    parser.add_argument('path', nargs='?', type=Path)
    args = parser.parse_args()
    if args.action in ('merge','snapshot') and not args.path:
        parser.error('缺少目标路径')
    check_key(args.root)
    if args.action == 'check':
        check()
    elif args.action == 'snapshot':
        snapshot(args.root, args.path)
    elif args.action == 'merge':
        merge(args.root, args.path)
