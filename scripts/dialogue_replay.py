"""Replay sanitized round-six prompts with a real model and a fake shop."""
import argparse
import getpass
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]
from test_nc_dialogue import DialogueTests

QUESTIONS = [
    ('有货吗',), ('只能用到24号是吗',), ('只有这个吗',), ('有满月的吗',),
    ('刷流都配置好了是吗？有教程吗', '没试过'), ('都没',),
    ('不会用，有教程吗',), ('刷流',), ('会教我怎么用吗',),
    ('直接下单吗',), ('我考虑一下',),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', action='store_true', help='Use paid Cubence calls')
    parser.add_argument('--model', default='gpt-6.1-sol')
    parser.add_argument('--host', choices=['api-lb.cubence.ai','api.cubence.ai'], default='api-lb.cubence.ai')
    args = parser.parse_args()
    if args.live and not sys.stdin.isatty():
        parser.error('请在交互终端中输入专用限额密钥')
    case = DialogueTests()
    try:
        case.setUp()
        if args.live:
            url = 'https://' + args.host + '/v1/chat/completions'
            print('仅发送模拟对话及内置资料，最多 11 次付费请求。', url, args.model)
            os.environ['NC_SALES_AI_URL'] = url
            secret = getpass.getpass('Cubence Key（不回显，留空退出）: ')
            if not secret:
                return 1
            case.client.post('/sales/settings',data=dict(_csrf=case.token,action='model',
                             model=args.model,secret=secret,enabled=1))
            del secret
            case.action('save',**case.form)
            case.action('activate',confirm='yes')
        else:
            print('离线回退演练，不调用真实模型。')
            case.start()
        history = []
        def remote(method,path,body=None):
            result = case.remote(method,path,body)
            if 'messages' in result:
                result['messages'] += history[-19:]
            return result
        case.api.side_effect = remote
        generated = 0
        for index, parts in enumerate(QUESTIONS,1):
            for part in parts[:-1]:
                case.incoming(part)
                history.append(case.msg.copy())
            case.incoming(parts[-1])
            totals = case.step()
            if len(case.sent) != index:
                raise RuntimeError('模拟会话缺少回复或出现重复发送')
            generated += totals.get('dialogue_generated',0)
            diagnostic = json.loads(case.config()['report'])['diagnostics'][-1]
            print(' / '.join(parts), '→', case.sent[-1], '｜', diagnostic, flush=True)
            history.append(case.msg.copy())
            case.stamp += 1
            history.append(dict(case.msg,direction='outgoing',status='sent',
                                sent_at=case.stamp,content=case.sent[-1]))
        print('模型草稿采用次数', generated, '，请逐条核对事实和语气。')
        return int(args.live and not generated)
    finally:
        case.doCleanups()


if __name__ == '__main__':
    sys.exit(main())
