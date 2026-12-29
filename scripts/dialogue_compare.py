"""Validate three fresh synthetic replays and print a per-turn Markdown review."""
import argparse
from collections import Counter
import html
import json
from pathlib import Path


def read(path, arm):
    rows=[]
    for n, line in enumerate(path.read_text(encoding='utf8').splitlines(), 1):
        row=json.loads(line)
        drafts=(row.get('trace') or {}).get('drafts',[])
        if (row.get('schema')!=3 or row.get('arm')!=arm or row.get('index')!=n
                or row.get('attempts')!=len(drafts)
                or any(not {'text','decision','reason','elapsed_ms'}<=d.keys() for d in drafts)):
            raise ValueError(f'{path} 第 {n} 行缺少诊断、序号错误或组别不符')
        rows.append(row)
    if not rows or len(rows)!={'round16':49,'s1':47,'s2':34,'autonomous':59}.get(rows[0]['suite']):
        raise ValueError(f'{path} 回放不完整或题组不支持')
    return rows


def escape(value):
    return html.escape(str(value)).replace('|','&#124;').replace('\n',' ')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('paths',type=Path,nargs=3,metavar='JSONL')
    data=[read(p,a) for p,a in zip(parser.parse_args().paths,'ABC')]
    settings={(r['suite'],r['mode'],r['model'],r['host']) for rows in data for r in rows}
    if len(settings)!=1:
        raise ValueError('题组、运行方式、模型或线路不一致')
    groups=list(zip(*data,strict=True))
    if any(len({(r['group'],r['buyer']) for r in turn})!=1 for turn in groups):
        raise ValueError('买家分组或原题不一致')
    print('# 三组逐轮对照\n')
    print(' · '.join(map(escape,settings.pop()))+'\n')
    for arm,rows in zip('ABC',data):
        stats=Counter(r['source'] for r in rows)
        print(f"- {arm} 共 {len(rows)} 轮，尝试 {sum(r['attempts'] for r in rows)} 次，"+
              '，'.join(f'{k} {v}' for k,v in stats.items()))
    print('\nB 仅为独立草稿，不能据此判断接管、交易或消息发送是否正确。\n')
    for turn in groups:
        r=turn[0]
        print(f"## 买家 {r['group']} · 第 {r['index']} 轮 · {escape(r['buyer'])}\n")
        for row in turn:
            print(f"- {row['arm']}（{row['source']}，{row['elapsed_ms']} ms）{escape(row['reply'] or '（无回复）')}")
            for d in (row['trace'] or {}).get('drafts',[]):
                print(f"  - {escape(d['decision'])} · {escape(d['reason'])} · {escape(d['text'])}")
        print()


if __name__=='__main__':
    main()
