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
from unittest.mock import patch
import nc_support
import nc_memory
import nc_dialogue
import nc_knowledge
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


# Round 15 synthetic buyer turns only. Each batch uses a fresh allowlist.
ROUND15 = {
    's1': [
        ['老板在不', '我想玩PT但啥都不懂', '盒子是干啥的', '买了你教我不', '要自己装东西吗', '多少钱', '能用多久', '行我先看看'],
        ['刷馒头的', '普通号没开V', '能刷不', '下载算不算', '那分享率咋办', '限速设多少', '开V有啥区别', '多少钱'],
        ['馒头VIP老用户', '备案弄过了', '这台啥配置', '单种限多少', '一个月大概多少上传', '到账呢', '有货没', '26号的还有吗'],
        ['我有馒头憨憨猫站', '馒头有V憨憨没', '哪个刷着划算', '猫站限速多少', '憨憨黑盒白盒', '刚才说哪个没V', '现在憨憨也开V了', '那推荐刷哪个'],
        ['一个月能刷多少上传', '真有60T？', '到账多少', '下载占流量不', '保证不', '一天多少', '只刷馒头VIP', '行吧多少钱'],
        ['带宽多少', '独享还是共享', '上下行各2.5？', '下载满了上传呢', 'CPU啥型号', '硬盘够不', '测速有没'],
    ],
    's2': [
        ['RS和G12哪个好', 'G12限速咋回事', '一天2T够不', '超了恢复要多久', 'RS流量多少', '价格差多少', '新手选哪个', '那就RS吧有货吗'],
        ['有货吗', '多少钱', '能用到啥时候', '太短了吧', '有长点的没', '26号多少钱', '两台呢', '算了一台怎么拍'],
        ['先两台', '改一台', '不要24的要26的', '26的两台', '不够就一台', '一共多少', '确定26号哈', '好'],
        ['会封号吗', '删种会不会HR', '数据安全吗', 'root给不', '会删我种子吗', '不用转人工', '你直接答', '行谢谢'],
        ['找人工', '在吗'],
    ],
}


ROUND16 = [
    ['老板我纯小白', 'PT是啥', '盒子买了咋用', '你教不', '多少钱', '能用多久'],
    ['馒头普通号', '能刷不', '下载算不', '开V区别大不', '限速多少', '有货吗'],
    ['我有馒头憨憨猫站', '馒头有V其他没', '刷哪个划算', '猫站限速', '憨憨黑盒吗', '刚才哪个没V'],
    ['一个月真刷60T？', '到账多少', '带宽共享的吧', '测速看看', '保证不', '一天多少'],
    ['RS和G12选哪个', 'G12限速咋回事', 'RS流量多少', '新手选哪个', '价格呢'],
    ['先两台', '改一台', '要26号的', '26号两台', '不够一台', '一共多少'],
    ['会封号吗', 'HR咋办', '删种行不', 'root给不', '数据安全吗', '不用转人工'],
    ['便宜点不', '别人60', '送几天', '算了考虑下', '对了教程有吗', '行吧多少钱'],
    ['找人工', '在吗'],
]


def baseline(panel,history,question):
    # Experimental arm B exists only in the fake-shop runner. Never feed its
    # output to the chat sender, sales renderer or persistent customer memory.
    entries=nc_knowledge.load(panel)[1]
    query=' '.join([t['text'] for t in history if t['role']=='买家'][-4:]+[question])
    context=nc_knowledge.assemble(entries,'rs',query)
    other=entries.get('g12',{})
    if other.get('enabled'):
        context.append((other['title'],other['spec']+' '+other['traffic']))
    data=dict(history=history[:],question=question,context=context)
    while data['history'] and len(json.dumps(data,ensure_ascii=False).encode())>39000:
        data['history'].pop(0)
    start=monotonic()
    nc_support.model_status.set('模型无结果')
    raw=nc_support.complete(panel,nc_dialogue.WRITER+' 本次无库存工具，不猜测实时交易信息。',data,generate=True,timeout=15)
    body=raw.get('text') if isinstance(raw,dict) else None
    text=nc_memory.redact(body) if isinstance(body,str) and body.strip() else ''
    reason='' if text else nc_support.model_status.get()
    return text,dict(intent='chat',decision='isolated' if text else 'failed',
                     reason=reason,text=text,elapsed_ms=round((monotonic()-start)*1000))


def regression_error(question,answer):
    """Mechanical checks only. The operator still reviews meaning and tone."""
    forbidden={
        '开V有啥区别': ('别家', '配置我不清楚'),
        '那分享率咋办': ('RssUrl','任务配置'),
        '普通号没开V': ('怎么用吗',),
        '单种限多少': ('普通用户',),
        '算了一台怎么拍': ('以前','之前那台','再租','01-24'),
        '26号多少钱': ('开始租','01-24'),
        'RS流量多少': ('怎么用吗','2 TB','滚动过去'),
    }
    required={'26号多少钱':'72','算了一台怎么拍':'请勿下单','RS流量多少':'120',
              '不够就一台':'01-26','一共多少':'72','确定26号哈':'01-26',
              '两台呢':'不足','单种限多少':'VIP'}
    if any(t in answer for t in forbidden.get(question,())) or required.get(question,'') not in answer:
        return '第十五轮回归失败 · '+question
    if question!='找人工' and ('已转人工' in answer or '历史参考记录如下' in answer):
        return '误转接或直接输出原始资料'
    return ''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--arm',choices=['A','B','C'],default='A',help='A 兼容模式，B 隔离纯模型，C 模型与只读工具')
    parser.add_argument('--live', action='store_true', help='真实调用所选服务，可能产生费用')
    parser.add_argument('--backup-model',default='',help='C 组备用线路模型，留空沿用主模型')
    parser.add_argument('--model', default='gpt-6.1-sol')
    parser.add_argument('--host', choices=['api-lb.cubence.ai','api.cubence.ai','bailian'], default='api-lb.cubence.ai')
    parser.add_argument('--expect-silence',type=int,nargs='+',default=[],help='自拟题中应由人工接管而停答的全局轮号，从 1 开始')
    parser.add_argument('--max-calls',type=int,help='本次回放模型调用上限，包含纠错')
    suite=parser.add_mutually_exclusive_group()
    suite.add_argument('--scenarios',type=Path,help='仅 C 组，UTF-8 JSON 二维数组，每组一名模拟买家，仅限合成问题')
    suite.add_argument('--round16',action='store_true',help='第十六轮陌生客户 49 轮')
    suite.add_argument('--round15',choices=('s1','s2'),help='第十五轮自由对话原题，分别 47、34 轮')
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
    official=args.host=='bailian'
    url=nc_support.endpoint() if official else 'https://'+args.host+'/v1/chat/completions'
    if official and (not nc_support.bailian(url) or not nc_support.replay_model(args.model)
                     or (args.backup_model and not nc_support.replay_model(args.backup_model))):
        parser.error('百炼需要北京 NC_SALES_AI_URL 和受支持的千问或 DeepSeek 模型 ID')
    if not nc_support.valid_model(args.model) or (args.backup_model and (
            args.arm!='C' or not nc_support.valid_model(args.backup_model)
            or (not official and not nc_support.standby_url(url)))):
        parser.error('检查模型 ID，备用模型需 C 组，Cubence 还需开启 NC_CUBENCE_FAILOVER=1')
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
    if args.round15:
        groups=[[(q,) for q in chain] for chain in ROUND15[args.round15]]
    if args.round16:
        groups=[[(q,) for q in chain] for chain in ROUND16]
    if args.arm!='A' and not args.jsonl:
        parser.error('对照实验必须指定 --jsonl 新文件')
    if args.scenarios:
        if args.arm!='C' or args.scenarios.stat().st_size>16384:
            parser.error('自拟题仅支持 C 组，文件上限 16 KiB')
        chains=json.loads(args.scenarios.read_text(encoding='utf-8'))
        if (not isinstance(chains,list) or not 1<=len(chains)<=12
                or any(not isinstance(chain,list) or not 1<=len(chain)<=40 for chain in chains)
                or sum(map(len,chains))>144
                or any(not isinstance(q,str) or not 1<=len(q.strip())<=100 or not q.isprintable()
                       or nc_memory.privacy_reason(q) for chain in chains for q in chain)):
            parser.error('需 1 至 12 组，合计最多 144 句，每组 1 至 40 句不含敏感信息的合成问题')
        groups=[[(q.strip(),) for q in chain] for chain in chains]
    total=sum(map(len,groups))
    silent=set(args.expect_silence)
    if silent and (not args.scenarios or min(silent)<2 or max(silent)>total):
        parser.error('停答轮号须为自拟题范围内的后续轮次')
    if args.free or args.stress or args.semantic or args.round16 or args.round15=='s2':
        silent.add(total)
    limit=min(2*total,args.max_calls if args.max_calls is not None else 2*total)
    if limit<1:
        parser.error('调用上限须为正整数')
    suite_name=next((name for name in ('round16','autonomous','livechat','consult','semantic','stress','free','extended')
                     if getattr(args,name)),args.round15 or ('custom' if args.scenarios else 'default'))
    if args.live and not sys.stdin.isatty():
        parser.error('请在交互终端中输入专用限额密钥')
    log=None
    if args.jsonl:
        log=open(
            args.jsonl,'x',encoding='utf8',opener=lambda name,flags:os.open(name,flags,0o600))
        args.diagnostics=True
    routes=Counter()
    calls=0
    complete=nc_support.complete
    def counted(*a,**kw):
        nonlocal calls
        if calls>=limit:
            raise SystemExit('已达调用上限，已停止，未完成本组')
        calls+=1
        return complete(*a,**kw)

    def record(reply,source,trace=None):
        actual=calls-before
        for draft in (trace or {}).get('drafts',[]):
            route=draft.get('route','primary')
            routes[route]+=1
            if draft.get('reason')=='模型超时':
                routes[route+'_timeout']+=1
            if route=='standby' and draft.get('decision')!='rejected':
                routes['rescued']+=1
        if actual!=len((trace or {}).get('drafts',[])):
            failures.append((index,'模型调用与草稿数量不符'))
            print('诊断缺失',index,actual,flush=True)
        if log:
            line=dict(schema=3,arm=args.arm,model=args.model,backup_model=args.backup_model or ('' if official else args.model),host=args.host,suite=suite_name,mode='live' if args.live else 'offline',
                      attempts=actual,group=group,index=index,buyer=' / '.join(parts),reply=reply,source=source,
                      elapsed_ms=round((monotonic()-started)*1000),trace=trace)
            print(json.dumps(line,ensure_ascii=False),file=log,flush=True)
    case = DialogueTests()
    try:
        case.setUp()
        case.enter_context(patch.dict(os.environ,NC_DIALOGUE_MODE=args.arm))
        case.enter_context(patch.object(nc_support,'complete',counted))
        case.form['test_buyers']=','.join(f'u{i}' for i in range(1,len(groups)+1))
        if args.live:
            if official and args.backup_model:
                print('已允许百炼切换同地址备用模型',args.backup_model)
            if args.arm=='C' and nc_support.standby_url(url):
                print('已允许使用同一密钥切换 Cubence 备用线路',nc_support.standby_url(url))
            print(f'仅发送模拟对话及内置资料，最多 {limit} 次付费请求。', url, args.model)
            os.environ['NC_SALES_AI_URL'] = url
            secret = getpass.getpass(('百炼' if official else 'Cubence')+' Key（不回显，留空退出）: ')
            if not secret:
                return 1
            case.client.post('/sales/settings',data=dict(_csrf=case.token,action='model',
                             model=args.model,backup=args.backup_model,secret=secret,enabled=1))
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
        if args.arm=='B':
            counts=Counter()
            index=0
            for group,chain in enumerate(groups,1):
                turns=[]
                for parts in chain:
                    index+=1
                    before=calls
                    started=monotonic()
                    question='，'.join(parts)
                    answer,attempt=baseline(case.a,turns,question)
                    source='generated' if answer else 'unavailable'
                    counts[source]+=1
                    record(answer,source,dict(drafts=[attempt],intent='isolated'))
                    turns.append(dict(role='买家',text=question))
                    if answer:
                        turns.append(dict(role='卖家',text=answer))
            print('仅隔离对照，无发送、无工具。',dict(counts),'调用尝试',calls)
            return int(bool(failures) or (args.live and not counts['generated']))
        history = []
        def remote(method,path,body=None):
            result = case.remote(method,path,body)
            if 'messages' in result:
                result['messages'] += history[-nc_memory.HISTORY_LIMIT:]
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
                before=calls
                started=monotonic()
                sent_before=len(case.sent)
                totals = case.step()
                if index in silent:
                    with case.a.monitor.db() as db:
                        state=db.execute('SELECT state FROM nc_service_chat WHERE shop=? AND chat=?',
                                         ('shop1',identity['chat_id'])).fetchone()
                    if len(case.sent)!=sent_before or calls!=before or not state or state['state']!='manual':
                        raise RuntimeError('人工接管后的停答验证失败')
                    record(None,'manual')
                    print(parts[-1],'→ 已转人工，保持停答')
                    continue
                if len(case.sent) != sent_before+1:
                    raise RuntimeError('模拟会话缺少回复或出现重复发送')
                counts.update({k[9:]:v for k,v in totals.items() if k.startswith('dialogue_')})
                diagnostic = (json.loads(case.config()['report']).get('diagnostics') or ['本地处理'])[-1]
                print(' / '.join(parts), '→', case.sent[-1], '｜', diagnostic, flush=True)
                if args.round16 and args.arm=='C':
                    if parts[-1] in ('便宜点不','别人60','送几天') and any(
                            word in case.sent[-1] for word in ('01-24','01-26','可用到','有现货')):
                        failures.append((index,'议价误报档期'))
                        print('验收失败',index,'议价误报档期')
                    if (parts[-1] in ('不够一台','一共多少') and '01-26' not in case.sent[-1]
                            or parts[-1]=='26号两台' and '不足' not in case.sent[-1]):
                        failures.append((index,'指定日期丢失'))
                        print('验收失败',index,'指定日期丢失')
                if args.round15:
                    problem=regression_error(parts[-1],case.sent[-1])
                    if problem:
                        failures.append((index,problem))
                        print('验收失败',index,problem,flush=True)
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
        if sum(counts.values()) != total-len(silent):
            raise RuntimeError('回复来源计数与回放轮数不一致')
        print(f"共 {total} 轮，{len(case.sent)} 条回复，AI 生成 {counts['generated']}，AI 识别后 NC 核验 {counts['facts']}，"
              f"本地处理 {counts['local']}，本地回退 {counts['fallback']}。")
        if args.diagnostics:
            print(f"主线路 {routes['primary']} 次，超时 {routes['primary_timeout']} 次，备用线路 {routes['standby']} 次，"
                  f"超时 {routes['standby_timeout']} 次，备用通过 {routes['rescued']} 次。")
            print('模型调用计数',calls,'，其中纠错也计入预算。')
            print('记录到的模型尝试次数',attempts,'，请逐条核对事实和语气。')
        return int(bool(failures) or (args.live and not counts['generated']))
    finally:
        if log:
            log.close()
        try:
            if args.live and official and hasattr(case,'a'):
                print('本组百炼请求统计（费用为原价估算）',json.dumps(nc_support.usage_report(case.a),ensure_ascii=False))
        finally:
            case.doCleanups()


if __name__ == '__main__':
    sys.exit(main())
