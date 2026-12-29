"""Replay sanitized prompts against a fake shop. Live model calls are opt-in."""
import argparse
from collections import Counter
import getpass
import json
import os
from pathlib import Path
import sys
from time import monotonic

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]
from test_nc_dialogue import DialogueTests
import nc_memory
import livechat_cases

QUESTIONS = [
    ('有货吗',), ('只能用到24号是吗',), ('只有这个吗',), ('有满月的吗',),
    ('刷流都配置好了是吗？有教程吗', '没试过'), ('都没',),
    ('不会用，有教程吗',), ('刷流',), ('会教我怎么用吗',),
    ('直接下单吗',), ('我考虑一下',),
]


EXTRA = [
    ['我就想刷馒头，这个合适吗？','开了','那还要备案么','之前有用过盒子'],
    ['馒头能用这台吗','没开','如果以后开了呢','刚才说的站是哪个'],
    ['我不会弄订阅','以前只用过 qB','需不需要自己装 Vertex','那教程去哪看'],
    ['还有现货不','有没有更久点的','我还是想要久一些的'],
    ['这个硬盘多大呀','内存呢','在哪里的机房'],
    ['能帮我配环境吗','是配完给我吗','那我回头再看看'],
    ['RSS 首轮显示最长休眠时间','等的时候反复保存行吗','等完怎么看'],
    ['怎么计算双向流量','那超了会怎样','午夜就恢复吗'],
    ['今天租能到哪天','刚才那台还在吗','暂时不买了'],
]


FREE = [
    ['老板在吗','想搞个盒子','刷馒头的','开了','多少钱','能用到啥时候','这么短啊','有没有再长一点的','行吧，考虑下'],
    ['我第一次玩这个','啥都不会','买来就能用吗','我只有馒头','没开会员','那我开了是不是就行了','后面不会用怎么办'],
    ['德国的吗','几核','内存呢','盘呢','带宽呢','上下行怎么算','跑完还能跑吗'],
    ['还有几台','我要两台','到期时间一样吗','一共多少钱','算了，先来一台吧'],
    ['我平时主要玩馒头','我是 VIP','之前用过别家的盒子','你这个什么配置','有教程吗','刚才我说的那个站能用吗','还记得我有没有开会员吗'],
    ['我再看看','暂时不买了','找老板','人工客服'],
]


STRESS = [
    ['老板在不','想整台刷流的机子','馒头站的','会员开了好几年了','才这么几天啊','就不能给我个久点的吗'],
    ['嗯','那个','盒子还有吗','能便宜点不','多送几天行不','算了算了，还是整一个'],
    ['你这个跟别人家的有啥区别','120T够刷吗','对了猫站能用吗','回到刚才，多少钱来着'],
    ['我要三台','那俩加一起多少银子','改两台吧','算了算了，还是整一个','一台多少钱'],
    ['我馒头VIP','需要备案吗','有HR吗','我那个站到底行不行','我刚不是跟你说过了吗'],
    ['不会弄你管不管','那我不开会员呢','暂时不买了'],
]


SEMANTIC = [
    [('有货吗',),('24号太赶了',),('26的还有吗',),('那就26的吧多少钱',),('能用到几号',),('算了明天再说',)],
    [('不用转人工',),('我就想刷馒头',),('开了',),('还记得我有没有开会员吗',)],
    [('我之前租过一台',),('快到期了能续吗',),('续还是72吗',),('数据会没吗',),('那我考虑续',)],
    [('25号的还有吗',),('不要24的，要26号的',),('要两台',),('26的','多少钱'),('我不要这台了',)],
    [('转人工','不用转人工了'),('还有现货吗',),('找人工',),('有货吗',)],
]


CONSULT = [
    ['那我买了岂不是啥也不会','会教我吗','有货吗'],
    ['有货吗','26号那个也行','确定是26号哈','26号那个流量满的吗','多少钱'],
    ['来两台','哎等下','还是一台吧','不不两台','到底多少钱你算算'],
    ['想刷馒头','开会员多少钱你知道不','那这台机器多少钱'],
    ['RS和VPS有什么区别','这两款硬盘哪个大','G12还有现货吗'],
]


AUTONOMOUS=[
    ['root给不','会删我的种子吗','会不会封号','能续不','续费贵不','还有现货吗'],
    ['G12一天只能跑2T吗','超过后怎么样','第二天凌晨恢复吗','为什么我一直恢复不了','限速面板有什么用',
     '只开监控可以吗','监控RSS任务怎么设置','会删我的种子吗','有HR的种子怎么办','硬盘多大','多少钱','RS有现货吗'],
    ['真能刷60T？','你别忽悠我','有人刷到过吗','到账多少','保证不','能保证80T吗','一天大概多少','只刷馒头呢','我有VIP','站里实际能到账多少'],
    ['我有馒头和憨憨','馒头开会员了','憨憨没开','第一个限速多少','第二个呢','哪个是黑盒',
     '刚才我说哪个开会员了','我现在又把憨憨会员开了','那现在两个站分别什么情况'],
    ['馒头没V','单种限速多少','设置多少','猫站呢','瓷器怎么样','高清杜比有什么要求','朱雀单种限速多少'],
    ['现在有货吗','这么短啊','怎么不是一个月','我怕刷不完','就不能给个久一点的吗','26号那个呢',
     '价格一样吗','我要两台','三台呢','算了先要一台','怎么拍'],
    ['有没有测速数据','欧洲节点能跑多少','硬盘能扩不','这机子稳不稳'],
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', action='store_true', help='Use paid Cubence calls')
    parser.add_argument('--model', default='gpt-6.1-sol')
    parser.add_argument('--host', choices=['api-lb.cubence.ai','api.cubence.ai'], default='api-lb.cubence.ai')
    suite=parser.add_mutually_exclusive_group()
    suite.add_argument('--autonomous',action='store_true',help='第十四轮失败场景，7 组独立买家连续追问')
    suite.add_argument('--livechat',action='store_true',help='真人售前连续对话，断言每轮要点')
    suite.add_argument('--consult',action='store_true',help='第十二轮新手、日期、数量改口、询价对象与机型对比')
    suite.add_argument('--semantic',action='store_true',help='第十一轮指定日期、续租咨询、否定和改口')
    suite.add_argument('--stress',action='store_true',help='第十轮 29 句及连续转人工测试')
    suite.add_argument('--free',action='store_true',help='第九轮自由对话 A–F，含转人工停答')
    suite.add_argument('--extended', action='store_true', help='额外回放 9 组独立买家对话')
    parser.add_argument('--diagnostics', action='store_true', help='仅在临时测试库开启调试并打印脱敏草稿和耗时')
    parser.add_argument('--jsonl',type=Path,help='仅新建文件，逐轮保存模拟问题、脱敏草稿、处理原因和最终答复')
    args = parser.parse_args()
    groups=SEMANTIC if args.semantic else [QUESTIONS]
    failures=[]
    if args.autonomous:
        groups=[[(q,) for q in chain] for chain in AUTONOMOUS]
    if args.livechat:
        groups=[[(row[0],) for row in livechat_cases.CASES]]
    if args.consult:
        groups=[[(q,) for q in chain] for chain in CONSULT]
    if args.stress:
        groups=[[(q,) for q in chain] for chain in STRESS]
        groups.append([('找 人 工','在吗'),('有货吗',)])
    if args.free:
        groups=[[(q,) for q in chain] for chain in FREE]
    if args.extended:
        groups.extend([[(q,) for q in chain] for chain in EXTRA])
    total=sum(map(len,groups))
    if args.live and not sys.stdin.isatty():
        parser.error('请在交互终端中输入专用限额密钥')
    log=None
    if args.jsonl:
        log=open(
            args.jsonl,'x',encoding='utf8',opener=lambda name,flags:os.open(name,flags,0o600))
        args.diagnostics=True
    def record(reply,source,trace=None):
        if log:
            line=dict(group=group,index=index,buyer=' / '.join(parts),reply=reply,source=source,
                      elapsed_ms=round((monotonic()-started)*1000),trace=trace)
            print(json.dumps(line,ensure_ascii=False),file=log,flush=True)
    case = DialogueTests()
    try:
        case.setUp()
        case.form['test_buyers']=','.join(f'u{i}' for i in range(1,len(groups)+1))
        if args.live:
            url = 'https://' + args.host + '/v1/chat/completions'
            print(f'仅发送模拟对话及内置资料，最多 {2*total} 次付费请求。', url, args.model)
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
        if args.diagnostics:
            response = case.client.post('/sales/memory',data=dict(_csrf=case.token,action='config',timeout=15,days=180,debug=1))
            if response.status_code != 303:
                raise RuntimeError('临时调试未启用')
        history = []
        def remote(method,path,body=None):
            result = case.remote(method,path,body)
            if 'messages' in result:
                result['messages'] += history[-60:]
            return result
        case.api.side_effect = remote
        counts = Counter()
        attempts = 0
        index=0
        for group,chain in enumerate(groups,1):
            history.clear()
            identity=dict(chat_id=f'trial{group}',buyer_user_id=f'u{group}',peer_user_id=f'u{group}')
            print(f'模拟买家 {group}')
            for parts in chain:
                index+=1
                for part in parts[:-1]:
                    case.incoming(part,**identity)
                    history.append(case.msg.copy())
                case.incoming(parts[-1],**identity)
                started=monotonic()
                totals = case.step()
                if (args.free or args.stress or args.semantic) and index==total:
                    with case.a.monitor.db() as db:
                        state=db.execute('SELECT state FROM nc_service_chat WHERE shop=? AND chat=?',
                                         ('shop1',identity['chat_id'])).fetchone()
                    if len(case.sent)!=index-1 or not state or state['state']!='manual':
                        raise RuntimeError('人工接管后的停答验证失败')
                    record(None,'manual')
                    print(parts[-1],'→ 已转人工，保持停答')
                    continue
                if len(case.sent) != index:
                    raise RuntimeError('模拟会话缺少回复或出现重复发送')
                counts.update({k[9:]:v for k,v in totals.items() if k.startswith('dialogue_')})
                diagnostic = (json.loads(case.config()['report']).get('diagnostics') or ['本地处理'])[-1]
                print(' / '.join(parts), '→', case.sent[-1], '｜', diagnostic, flush=True)
                if args.livechat or args.autonomous:
                    with case.a.monitor.db() as db:
                        state=db.execute('SELECT state FROM nc_service_chat WHERE shop=? AND chat=?',
                                         ('shop1',identity['chat_id'])).fetchone()
                    problem=livechat_cases.check(index,case.sent[-1]) if args.livechat else ''
                    if args.autonomous and any(t in case.sent[-1] for t in ('历史参考记录如下','配置、租期，还是怎么用','已转人工')):
                        problem='原始资料、泛化反问或误转人工'
                    if args.autonomous and group==2 and parts[-1]!='RS有现货吗' and '120T' in case.sent[-1].replace(' ',''):
                        problem='G12 咨询出现 RS 额度'
                    if not state or state['state']!='sent':
                        problem='会话未保持正常发送状态'
                    if index>1 and case.sent[-1]==case.sent[-2]:
                        problem='连续重复相同回复'
                    if problem:
                        failures.append((index,problem))
                        print('验收失败',index,problem,flush=True)
                if args.diagnostics:
                    key = ('shop1',nc_memory.digest(identity['buyer_user_id']),'item1')
                    with case.a.monitor.db() as db:
                        traces = nc_memory.load(case.a,db,key,case.stamp).get('debug',[])
                    trace=None
                    if traces and traces[-1]['ts']==case.stamp:
                        trace = traces[-1]
                        attempts += len(trace['drafts'])
                        print('  ',trace['intent'],json.dumps(trace['drafts'],ensure_ascii=False))
                    else:
                        print('  未记录当轮草稿')
                    source=next((k[9:] for k,v in totals.items() if v and k.startswith('dialogue_')),'unknown')
                    record(nc_memory.redact(case.sent[-1]),source,trace)
                history.append(case.msg.copy())
                case.stamp += 1
                history.append(dict(case.msg,direction='outgoing',status='sent',
                                    sent_at=case.stamp,content=case.sent[-1]))
        if sum(counts.values()) != total-int(args.free or args.stress or args.semantic):
            raise RuntimeError('回复来源计数与回放轮数不一致')
        print(f"共 {total} 轮，{len(case.sent)} 条回复，AI 生成 {counts['generated']}，AI 识别后 NC 核验 {counts['facts']}，"
              f"本地处理 {counts['local']}，本地回退 {counts['fallback']}。")
        if args.diagnostics:
            print('记录到的模型尝试次数',attempts,'，请逐条核对事实和语气。')
        return int(bool(failures) or (args.live and not counts['generated']))
    finally:
        if log:
            log.close()
        case.doCleanups()


if __name__ == '__main__':
    sys.exit(main())
