"""Public conversation context. No credentials, checkout tools or inventory writes."""
import re
import unicodedata

import nc_knowledge
import nc_memory
import nc_research
import nc_sales


def families(plain,allow_bare_vps=False):
    names={family for family,pattern in (
        ('rs',r'(?<![a-z])rs(?:1000)?(?![a-z0-9])|g9\.5'),
        ('vps',r'(?<![a-z])vps1000(?![a-z0-9])|g12(?!\d)'))
            if re.search(pattern,plain,re.I)}
    if allow_bare_vps and re.search(r'(?<![a-z])vps(?![a-z0-9])',plain,re.I):
        names.add('vps')
    return names


def product_key(entries,bound,question,previous):
    """Explicit subject beats short follow-up context. Never change the listing."""
    names=families(question)
    if not names:
        if re.search('当前商品|这条商品|回到原来|挂的这款',question):
            return bound
        old=previous.get('product',bound) if previous.get('listing')==bound else bound
        return old if entries.get(old,{}).get('enabled') else None
    choices=[k for k,v in entries.items() if v['kind']=='product' and v['enabled']
             and families(v['title'])==names]
    return bound if bound in choices else choices[0] if len(choices)==1 else None


def focus(key,q,facts,previous):
    """Topic hints for retrieval and outages, never an instruction to quote or transact."""
    sites=list(dict.fromkeys(m[2] for m in nc_memory.site_mentions(q)))
    if not sites and facts.get('站点'):
        sites=[facts['站点']]
    if not nc_memory.site_mentions(q) and re.search('两个站|这俩|这些站|分别|哪个刷|推荐.*哪个|哪个.*(?:盒|会员|VIP|限速)',q,re.I):
        sites=list(facts.get('各站会员',{}))[-10:] or sites
    old=previous.get('topic') if previous.get('product')==key else ''
    target=previous.get('active_site') if old=='site' else None
    if target and re.fullmatch(r'(?:那|这个站|那个站|刚才那个|你推荐的)*(?:单种|限速|下载|会员|黑盒|白盒|备案|HR|保种|算下载|下Free)(?:限速|设多少|多少|呢|吗|算|怎么算|有要求吗|怎么设)*[？?。]?',q.strip(),re.I):
        return dict(product=key,topic='site',sites=[target],active_site=target)
    topic=''
    if re.search('限速面板|监控|托管|删.*(?:种|文件)|仅监|保护分类|限速.*保.*种|只勾.*[Rr][Ss][Ss]',q) or (old=='panel' and re.search('HR|种子|分类|RSS|暂停|文件|做种|会停|被动|限速|下载中的|那下载的',q,re.I)):
        topic='panel'
    elif sites and re.search('单种|每种|单个种子',q):
        topic='site'
    elif re.search('测速|跑分|欧洲节点|法兰克福|巴黎|speedtest|iperf',q,re.I):
        topic='bench'
    elif re.search('站内|到账|入账|记账|上限.*倍|三倍|3倍|除三',q) or (old=='accounting' and re.search('咋算|怎么算',q)):
        topic='accounting'
    elif re.search(r'刷多少|上传量|刷到|刷出|保证.*[Tt]|真有\s*\d+\s*[Tt]|刷\d|每月.*上传|一个月.*上传',q):
        topic='estimate'
    elif re.search('上下行|双工|上行下行|下载满了|独享还是共享|上下共用',q):
        topic='bandwidth'
    elif re.search('下载.*(?:占|扣).*流量|流量多少|多少流量|滚动|过了.*[Tt]|超了|超过|午夜|凌晨|清零|恢复高速|恢复不了|一天.*2[Tt]|双向流量|高速流量',q):
        topic='traffic'
    elif sites and (len(sites)>1 or nc_memory.site_name(q) or re.search('单种|黑盒|白盒|第.个|VIP|会员|开V|普通号|分享率|下载算|算下载|能刷|限速|设多少|设置多少|备案|封号|保种|HR',q,re.I)):
        topic='site'
    elif old=='accounting' and re.search('一天|每天',q):
        topic='estimate'
    elif old=='bench' and re.search('一天|每天|每日',q):
        topic='estimate'
    elif old and re.search('保证|忽悠|真的|真能|靠谱吗|多少|有人|恢复|限速|那下载|然后|第二天|超过|能达到',q):
        topic=old
    result=dict(product=key,topic=topic,sites=sites)
    if topic=='site' and len(sites)==1 and nc_memory.site_name(q):
        result['active_site']=sites[0]
    return result


RATE_FACTORS={'Mbps':125000,'MB/s':1000000,'MiB/s':1048576,'Gbps':125000000}
RATE=re.compile(r'(?<![\d.])(\d+(?:\.\d+)?)\s*(Mbps|MB/s|MiB/s|Gbps)(?![A-Za-z])')
BARE_RATE=re.compile(r'\d+(?:\.\d+)?\s*[MG](?![a-zA-Z])',re.I)
UNIT_NOTE='Mbps 是兆比特每秒，MB/s 是十进制兆字节每秒，MiB/s 是二进制兆字节每秒。只换算明确的单位。'


def transfer_answer(question,profile):
    """Decimal theoretical throughput. Do not infer an unlabelled rate or a live quota."""
    q=re.sub(r'[\s，,?？。]','',unicodedata.normalize('NFKC',question))
    if re.fullmatch(r'(?:那|这款|这台)?(?:120[Tt][Bb]?)?满速(?:能|可以)?(?:跑|用|刷)(?:多久|几天|多长时间)(?:用完|跑完|刷完)?[呀呢啊]?',q):
        rs=nc_knowledge.DEFAULTS['rs']
        if all(profile.get(k)==rs[k] for k in ('title','spec','traffic')):
            days=120e12/(2.5*RATE_FACTORS['Gbps']*86400)
            return f'按上下行合计持续跑满 2.5 Gbps 算，120 TB 理论上约 {days:.2f} 天用完。实际速度有波动，通常会更久。'
    match=re.fullmatch(r'(?:那|如果|按|换成|改成)?(?:上传|上行)?(?:限速|限到|限)?(?:到|在)?(\d{1,6}(?:\.\d{1,6})?)'
                       r'(Mbps|MB/s|MiB/s|Gbps|[Mm])?(?:跑满|跑|传|持续)?(?:一天|每天|24小时)(?:能|可以)?'
                       r'(?:上?传|跑|刷)?多少(?:流量|上传|[Tt][Bb]?)?[呢啊]?',q)
    if match:
        n,unit=match.groups()
        def amount(source):
            gb=float(n)*RATE_FACTORS[source]*86400/1e9
            return f'{gb/1000:.5g} TB' if gb>=1000 else f'{gb:.5g} GB'
        units=[unit] if unit in RATE_FACTORS else ['MB/s','Mbps']
        return '持续跑满一天，'+'，'.join(f'{n} {u} 约 {amount(u)}' for u in units)+'。这是理论传输量，站内入账另算。'
    return ''


def unit_answer(question):
    q=re.sub(r'[\s?？。]','',unicodedata.normalize('NFKC',question))
    if re.fullmatch(r'(?:Mbps|MB/s|MiB/s)(?:和|跟)(?:Mbps|MB/s|MiB/s)(?:有啥区别|有什么区别|区别)',q):
        return UNIT_NOTE
    q=re.sub(r'^(?:那么|那|请问|帮我算下|所以|比如|如果是)(?:把)?','',q)
    match=re.fullmatch(r'(\d{1,6}(?:\.\d{1,6})?)(Mbps|MB/s|MiB/s|Gbps)(?:换算成|换成|折合|等于|是|合|=)?多少(Mbps|MB/s|MiB/s|Gbps)',q)
    if not match:
        return ''
    n,source,target=match.groups()
    value=float(n)*RATE_FACTORS[source]/RATE_FACTORS[target]
    return f'{n} {source} ≈ {value:.8g} {target}。'


def rates(text):
    """Compare byte rates without folding the case of the bit/byte symbol."""
    return [float(n)*RATE_FACTORS[u] for n,u in RATE.findall(text)]


def site_cards(entries,key,sites,facts,rows):
    """Build ephemeral per-site records, never merge one site's benefits into another."""
    catalog={record['name']:code for code,record in nc_research.SITES.items()}
    table={row[0].upper():row for row in rows if len(row)>=14}
    cards={}
    for name in sites:
        code=catalog.get(name)
        if not code:
            continue
        row=table.get(code)
        level=facts.get('各站会员',{}).get(name)
        if not level and facts.get('站点')==name:
            level=facts.get('会员')
        card={'买家会员':level or '未知','历史依据':nc_research.SITES[code]['detail']}
        if row:
            for field,i in [('黑白盒',1),('盒子限制原文',2),('单种参考 MB/s',3),('VIP历史条件',11),('HR',13)]:
                if row[i].strip() not in ('','/','—') and not nc_memory.blocked(row[i]):
                    card[field]=row[i][:220]
            limit=card.get('盒子限制原文','')
            single=card.get('单种参考 MB/s','')
            if BARE_RATE.search(limit):
                card['限速待核对']='盒子限制未标明完整单位'
            elif rates(limit) and re.fullmatch(r'\d+(?:\.\d+)?',single) and min(rates(limit))<float(single)*1000000:
                card['限速待核对']='单种参考高于盒子限值，需确认合计范围'
        for topic in ('speed','vip','box','hr'):
            item=entries.get('review_'+code+'_'+topic,{})
            if item.get('enabled') and item.get('scope','') in ('',key) and not nc_memory.blocked(item['body']):
                card['卖家核定_'+topic]=item['body'][:320]
        if (code=='PTER' and re.search(r'vip\s*[+＋]\s*黄星免下载',card.get('VIP历史条件',''),re.I)
                and '卖家核定_vip' not in card and '卖家核定_box' not in card):
            card['免计下载条件']={'同时需要':['VIP','黄星'],'黄星':facts.get('猫站黄星','未知'),
                              '已满足':level=='已开通 VIP' and facts.get('猫站黄星')=='有'}
        cards[name]=card
    return cards


def rate_advice(cards,q,focus):
    # A site reference is not a guarantee or a safe client setting.
    if focus['topic']!='site' or not re.search('单种|限速|设多少|设置多少|限多少',q):
        return ''
    names=[x[2] for x in nc_memory.site_mentions(q)] or focus['sites']
    if len(names)!=1:
        return ''
    name=names[0]
    card=cards.get(name,{})
    if not card.get('限速待核对'):
        return ''
    review=card.get('卖家核定_speed','')
    if review and rates(review) and not BARE_RATE.search(review) and re.search('合计|单种|总限速',review):
        return ''  # the reviewed entry is given to the writer
    single=card.get('单种参考 MB/s','')
    old='旧表单种参考是 '+single+' MB/s，' if re.fullmatch(r'\d+(?:\.\d+)?',single) else ''
    return name+old+'但'+card['限速待核对']+'。先核对站内单位和限速范围，别直接照填。'


def track_choice(focus,facts,reply):
    # Prefer an explicit recommendation over a site named in the preamble.
    candidates=[]
    for start,end,name in nc_memory.site_mentions(reply):
        if name not in facts.get('各站会员',{}):
            continue
        prefix=reply[:start].strip()
        if re.search(r'(?:^|[，。！：,])(?:那就|还是|我会|我)?(?:建议|优先|推荐|先|就|选|刷)(?:优先)?(?:刷|用|选|看看)?$',prefix):
            focus.update(topic='site',active_site=name,sites=[name])
            return
        if not prefix and re.match('[。，！,]|更合适|更划算',reply[end:]):
            candidates.append(name)
    if len(candidates)==1:
        focus.update(topic='site',active_site=candidates[0],sites=candidates)


def benefit_answer(cards,q,focus,last):
    """Use only a documented condition, and distinguish a hypothetical from buyer history."""
    rule=cards.get('猫站',{}).get('免计下载条件')
    if not rule or focus['sites']!=['猫站']:
        return ''
    if not (re.search('黄星|免下载|免计下载|下载算|算下载|计下载|下载计',q)
            or ('黄星' in last and re.fullmatch('(?:那|我)?(?:现在呢|还免吗|有|有的|没|没有|那呢)[？?]?',q))):
        return ''
    if re.search('刚说|记得|说过',q):
        return {'有':'你说猫站有黄星。','无':'你说猫站没有黄星。','未知':'你还没确认猫站有没有黄星。'}[rule['黄星']]
    if re.search('如果|假如|假设|要是',q):
        return '按旧表，猫站有 VIP 再加黄星，才满足免计下载条件。'
    if re.fullmatch('(?:那)?(?:现在呢|还免吗)[？?]?',q):
        return '按旧表，你说的两项条件都满足了。' if rule['已满足'] else '目前还不能按免计下载来算。'
    if rule['已满足']:
        return '按你说的 VIP 加黄星，符合猫站旧表里的免计下载条件。'
    if rule['黄星']=='无':
        return '没黄星的话，按猫站旧表，单有 VIP 还不够。'
    if rule['黄星']=='有':
        return '有黄星还得同时有 VIP，才符合猫站旧表的免计下载条件。'
    return '猫站按旧表要 VIP 和黄星同时满足。你有黄星吗？'


def unqualified_exemption(part):
    """A condition or denial qualifies only its own claim, never a later promise."""
    for clause in re.split(r'[。；;！？!?，,]|但是|不过|然而',part):
        for claim in re.finditer(r'免(?:计|算)?下载|不(?:计|算)(?:入)?下载|下载(?:量)?不(?:计|算|入账|扣)',clause):
            before=clause[:claim.start()]
            after=clause[claim.end():]
            if re.search(r'(?:不|不满足|不享受|不享有|不能享受|不符合|不具备|没法享受|无法享受|别急着按)$',before):
                continue
            if re.search(r'(?:不能|不应|不可|没法|无法|不代表|不等于|不自动|不一定|不算|并非|不是|别|是否)(?:直接|当成|按|认定|说|算|就|享受|自动|能|有|可以|你|是|会){0,5}$',before):
                continue
            if re.match(r'(?:量)?(?:就?不算你享有|条件|资格|权益|待遇|规则|得|要|需|还要|还需|还得|都不满足|取决于|看|不成立|不满足|要看)',after):
                continue
            if re.search(r'两项(?:一起|同时)?才(?:按历史待遇)?$',before):
                continue
            if re.search(r'黄星.{0,6}(?:才|同时满足|都满足|一起满足|缺一不可)',before):
                continue
            if re.search(r'(?:没|无|缺|没有)黄星.{0,4}不能$',before):
                continue
            return True
    return False


SITE_VALUE=re.compile(r'(?<![\d.])(\d+(?:\.\d+)?)\s*(位|小时|分钟|倍|Mbps|Gbps|MB/s|MiB/s)(?![a-zA-Z])')


def site_number_issue(text,cards,focus,entries,key):
    """Match quantities against the relevant site only, never examples or buyer claims."""
    if focus['topic'] not in ('site','accounting') or not cards:
        return ''
    mentions=nc_memory.site_mentions(text)
    if mentions:
        segments=[(name,text[start:mentions[i+1][0] if i+1<len(mentions) else None])
                  for i,(start,end,name) in enumerate(mentions)]
        if len({m[2] for m in mentions})==1:
            segments.append((mentions[0][2],text[:mentions[0][0]]))
    elif len(focus['sites'])==1:
        segments=[(focus['sites'][0],text)]
    else:
        return ''
    for name,part in segments:
        card=cards.get(name)
        if not card or not SITE_VALUE.search(part):
            continue
        material=[v for field,v in card.items() if isinstance(v,str) and field!='买家会员']
        single=re.match(r'^\s*(\d+(?:\.\d+)?)(?:$|[；;，,])',card.get('单种参考 MB/s',''))
        if single:
            material.append(single[1]+' MB/s')
        for identifier in {'馒头':('mt_box','mt_cap','mt_vip'),'憨憨':('hh_box','hh_cap')}.get(name,()):
            item=entries.get(identifier,{})
            if item.get('enabled') and item.get('scope','') in ('',key):
                material.append(item['body'])
        supported=set(SITE_VALUE.findall(' '.join(material).replace('三倍','3倍')))
        product=entries.get(key,{})
        specs=SITE_VALUE.findall(product.get('spec','')+' '+product.get('traffic','')) if product.get('enabled') else []
        for match in SITE_VALUE.finditer(part):
            value,unit=match.groups()
            prefix=re.split('[。；;！？!?，,]',part[:match.start()])[-1]
            if (value,unit) in specs and re.search('整机|服务器|上下行|总带宽',prefix) and '单种' not in prefix:
                continue
            if (value,unit) not in supported:
                return name+'资料未支持“'+value+unit+'”，删去这一项，保留有依据的回答。'
    return ''


def benefit_check(cards,text,question,focus):
    """Do not transfer a conditional exemption to every VIP or to another site."""
    cat=cards.get('猫站',{})
    rule=cat.get('免计下载条件')
    if not rule or rule['已满足']:
        return ''
    if re.search('带宽|服务器流量|机器流量',question) and '猫站' not in text:
        return ''
    names={m[2] for m in nc_memory.site_mentions(text)}
    if '猫站' not in names and (names or focus.get('sites')!=['猫站']):
        return ''
    # Scope the check to clauses following the site, stopping at the next named site.
    mentions=nc_memory.site_mentions(text)
    parts=[text[end:mentions[i+1][0] if i+1<len(mentions) else None]
           for i,(_,end,name) in enumerate(mentions) if name=='猫站'] if mentions else [text]
    if not any(unqualified_exemption(part) for part in parts):
        return ''
    answer=benefit_answer(cards,question,focus,'')
    if answer:
        return answer
    answer='猫站按旧表要 VIP 和黄星同时满足，单有 VIP 不能认定免计下载。'
    if rule['黄星']=='未知' and cat['买家会员']=='已开通 VIP':
        answer+='你有黄星吗？'
    return answer


def site_preference(cards,entries,key):
    """Only prefer a documented advantage for the specific pair and buyer."""
    if set(cards)!={'馒头','猫站'} or cards['馒头']['买家会员']!='已开通 VIP' or cards['猫站']['买家会员']!='未开通':
        return ''
    item=entries.get('mt_vip',{})
    if (item.get('enabled') and item.get('scope','') in ('',key)
            and item.get('body')==nc_knowledge.DEFAULTS['mt_vip']['body']
            and not any('卖家核定_vip' in c or '卖家核定_box' in c for c in cards.values())):
        return '想保分享率，优先馒头。按现有资料，你的 VIP 不计下载，上传仍要看站内统计上限。'
    return ''


def evidence(panel,entries,state,q,doc):
    """Only merchant material in the active scope can support technical quantities."""
    key=state['product']
    sites=state['sites']
    hints={'estimate':'月上传经验','accounting':'上传记账','bench':'测速资料','site':'会员 盒子 单种限速'}
    query=' '.join([q,*sites,hints.get(state['topic'],'')])
    context=nc_knowledge.assemble(entries,key,query,sites=sites,limit=11000)
    references={}
    if sites:
        for name in sites:
            row=nc_sales.site_answer(name.casefold(),doc,panel.tenant_portal.SITE_NAMES)
            if row and not nc_memory.blocked(row[1]):
                references[name]=row[1][:900]
    return context,references


def site_brief(site,q='',rows=()):
    entry=next((v for v in nc_research.SITES.values() if v['name']==site),None)
    if not entry or entry['status']=='仅旧表':
        return site+'的盒子规则还要以站内公告为准，先看是否限制机房和单种上传。'
    detail=entry['detail']
    if site=='猫站' and detail.startswith('两处均列白盒'):
        detail='按历史资料是白盒。'+detail.split('。',1)[-1]
    if site=='馒头' and '黑盒' not in detail:
        detail='黑盒。'+detail
    if re.search('单种|限速|设多少',q) and '冲突' not in entry['status'] and '/s' not in detail:
        for row in rows:
            if nc_research.SITES.get(row[0])==entry and row[3].isdigit():
                return site+'单种历史参考是 '+row[3]+' MB/s，设置前再看站内最新要求。'
    return site+'这边，'+detail


def supporting_answer(q,facts,entries,state,advice,rows):
    """Focused evidence for the model and a short answer if generation fails."""
    key,topic,sites=state['product'],state['topic'],state['sites']
    product=entries[key]
    def body(name):
        e=entries.get(name,{})
        return e['body'] if e.get('enabled') and e.get('scope','') in ('',key) else ''
    if re.search('(?:手机|网页).*(?:关掉|关机|锁屏|断网|关了)',q) and 'qB' in product['spec']:
        return '关掉浏览器不影响服务器上的 qB 任务，只要任务还在运行就能继续传。'
    if re.search('手机.*(?:行|能用|操作|没电脑)|没电脑',q) and 'qB' in product['spec']:
        return '手机浏览器就能操作，下载和做种都在服务器上跑，不用一直开着电脑。'
    if re.search('盒子.*(?:干啥|做啥|干什么|干嘛|什么用|是什么)|什么是盒子',q):
        return '盒子就是远程服务器，可以全天下载和做种，不用家里的电脑一直开着。'
    if re.search('啥都不懂|啥也不懂|完全不懂',q):
        return '先看看你用的站点支不支持盒子，发货后有图文教程。你主要用哪个站？'
    if re.fullmatch('(?:那)?HR(?:咋办|怎么办|怎么处理)[？?]*',q,re.I):
        return '有 HR 的种子先保种，按该种要求核对做种时长和分享率，确认解除 HR 后再删。'
    if topic=='bench' and re.search('保证|保底',q):
        return '测速只是当时到那个节点的结果，实际速度受线路和对端影响，不能保证一直跑到这个速度。'
    if topic=='bench':
        data=body('review_'+key+'_bench') or body('rs_bench')
        if data and data==nc_knowledge.DEFAULTS['rs_bench']['body'] and re.search('欧洲|法兰克福|巴黎',q):
            return '同系列公开测速，'+('巴黎发送约 2.44 Gbps，接收约 2.04 Gbps。' if '巴黎' in q else '法兰克福上传约 2.48 Gbps，下载约 2.37 Gbps。')+'上下行分开测，仅供参考。'
        return data or '这款暂时没有对应线路的测速数据。'
    if topic=='panel':
        if re.search('删.*HR',q,re.I):
            return '没达到保种要求就删可能会触发 HR。先看该种的站规，再把对应分类加入 HR 保护。'
        if re.search('删|文件|清理',q):
            return '仅监控不会删种。开启托管后，限速时未受保护的 qB 任务和文件会被删除，先核对保护分类。'
        if re.search('HR|保护分类',q,re.I):
            return '把 qB 里对应的分类填进 HR 受保护分类。限速时做种的限制上传，下载中的暂停，仍要留意站内保种时间。'
        if re.search('怎么|设置|勾选',q):
            return '在全局设置里读取 Vertex RSS 任务，点修改选择，勾选需要联动的任务并保存选择。先核对 qB 保护分类，再开启托管。'
        if re.search('仅|只开|不开',q):
            return '仅监控只看状态，不会停 RSS，也不会动 qB。开启托管后才会联动已勾选的订阅。'
        return '限速期间减少新流量，方便恢复高速。开启托管会暂停勾选的 RSS，同时处理 qB，未受保护的任务和文件会被删除。'
    if topic=='bandwidth' and body('rs_link'):
        return advice or body('rs_link')
    if re.search('数据安全|文件安全吗',q):
        return '重要文件建议另做备份。开启限速托管前先核对保护分类，避免误删。'
    if re.search('会不会.*封号|会被?封号吗|有封号风险',q):
        return '有风险，尤其要注意盒子备案、单种限速和保种要求。'+('具体以'+sites[-1]+'当前站规为准。' if sites else '你主要用哪个站？')
    if re.search('硬盘|磁盘|盘能',q) and re.search('扩|加大|加盘|够|小',q):
        if re.search('扩|加大|加盘',q):
            return '按当前配置出租，能否扩盘还没有确认。'
        return '少量轮换下载做种可以，长期保留大包容易占满。要留意保种要求，别直接自动删种。'
    if re.search('稳不稳|稳定吗|国内连接',q):
        return '实际速度和稳定性还受线路、运营商和时段影响，机房测速不能代表你本地的连接。'
    if product.get('price') and '重置日' in product['price'] and re.search('怎么不是一个月|为什么.*(?:一个月|满月)|怕刷不完',q):
        return ('刷不刷得完主要看种子数量和热度，集中跑通常够用，没法保证一定跑完。'
                if '刷' in q else '这款按流量重置日截止，从现在开始用就不一定刚好满一个月。')
    if topic=='traffic' and re.search('下载.*(?:占|扣).*流量',q) and '双向' in product['traffic']:
        return '下载也占流量，上传和下载合计。'+product['traffic']
    if topic in ('estimate','accounting','traffic') and re.fullmatch('(?:能)?保证不[？?]*',q):
        return '这个不能保证哈。'
    if topic=='traffic' and key=='rs' and re.fullmatch('一天多少[？?]*',q):
        return '上传量每天会有波动，主要看种子数量和热度。'+product['traffic']
    if topic=='accounting' and re.search('保证|保底|保我',q):
        return '不能保证具体入账量，种子热度和站内统计限制都会影响结果。'
    if topic=='accounting' and re.search('到账|入账|不一样|差|多少|咋算|怎么算',q):
        cap=body({'馒头':'mt_cap','憨憨':'hh_cap'}.get(facts.get('站点'),''))
        return '机器统计实际上传，站内按规则记账，不能直接换算。'+cap
    if topic=='estimate':
        if '一天' in q:
            if key=='rs' and body('rs_estimate')==nc_knowledge.DEFAULTS['rs_estimate']['body']:
                return '按满流量跑 30 天粗算，平均每天上传约 2–3T，具体看当天种子热度。'
            return '每天没有固定量，主要看当天的种子数量和热度。'
        if re.search('保证|保底|忽悠|真能|真有|真刷|靠谱',q):
            if '保证' in q or '保底' in q:
                return '不能保证。每天种子的数量、大小和热度都不同，站内统计还可能打折。'
            if '忽悠' in q:
                return '这是机器上传的经验范围，下载也占双向流量，实际入账得看站规。'
            return body('rs_estimate') or '上传量主要看每天种子的数量、大小和热度。'
        if not advice and re.search('有人|客户|案例',q):
            return '没法拿别人的上传量当承诺，同一台机器碰上不同的种子，上传量也会有差别。'
    if topic=='traffic' and re.search('流量多少|多少流量',q):
        return product['traffic']
    if topic=='traffic' and key=='g12':
        if product['traffic']==nc_knowledge.DEFAULTS[key]['traffic']:
            if re.search('一直|恢复不了',q):
                return '限速后继续下载和上传，新流量也会计入过去 24 小时。先减少流量，等累计用量降下来。'
            if re.search('凌晨|午夜|清零|第二天',q):
                return '午夜不会清零。滚动看过去 24 小时，累计流量降到限速条件以下才自动恢复。'
            if '恢复' in q:
                return '没有固定等待时间。'+product['traffic']
            if re.search('超了|超过后',q):
                return '超过后限速至 200 Mbps，仍可传输，新流量也计入滚动用量。'
        return product['traffic']
    if topic=='site' and sites:
        if len(sites)>1:
            known=facts.get('各站会员',{})
            if re.search('刚才|哪个.*会员|记得',q):
                return '，'.join(s+('已开 VIP' if known.get(s)=='已开通 VIP' else '没开 VIP' if known.get(s) else '会员状态还不确定') for s in sites)+'。'
            if re.search('黑盒|白盒',q) and set(sites)=={'馒头','憨憨'}:
                return '馒头和憨憨都按黑盒看，普通用户要注意下载量和分享率。'
            if re.search('分别|什么情况',q) and set(sites)=={'馒头','憨憨'}:
                return ''.join(body('mt_vip' if known.get(s)=='已开通 VIP' else 'mt_box') if s=='馒头' else body('hh_box') for s in sites)
            if re.match('我有',q):
                return '这几个站的盒子规则要分开看，哪些开了 VIP？'
            return ''.join(site_brief(s).split('。')[0]+'。' for s in sites[:3])
        site=sites[0]
        if site=='馒头' and re.search('下载算|算下载|普通号没开',q):
            return body('mt_vip' if facts.get('会员')=='已开通 VIP' else 'mt_box') or advice
        if site=='馒头' and re.search('分享率|开V|开会员|有啥区别',q,re.I) and not re.search('如果|假如|的话|要是',q):
            regular,vip=body('mt_box'),body('mt_vip')
            if '分享率' in q and regular and '计下载' in regular:
                return regular.split('。')[0]+'。先控制下载量，多做种，按站内实际记账的上传和下载看分享率。'
            if regular and vip:
                return regular.split('。')[0]+'。'+vip
        if re.fullmatch('(?:已|已经)?备案(?:已经)?(?:弄过|弄好|办好|过|好)了',q):
            return '好，备案这一步你已经办过了。'
        if site=='馒头' and re.search('HR|保种',q,re.I) and not advice:
            return '馒头的 HR 要看具体种子的保种要求，不能只凭 VIP 判断。'
        if re.search('的话|假如|如果|要是',q):
            return advice
        if site=='馒头' and facts.get('会员')=='已开通 VIP' and re.search('限速|单种|第.个|开会员|开了|有V',q,re.I):
            return body('mt_vip') or advice
        if site in ('馒头','憨憨') and re.search('设多少|设置多少|第.个|没开|没V|普通号|有V',q,re.I):
            return body('mt_box' if site=='馒头' else 'hh_box') or advice
        if site not in ('馒头','憨憨') and (nc_memory.site_name(q) or re.search('单种|限速|第.个',q)):
            return site_brief(site,q,rows)
    return advice


# Byte rates and bit rates are distinct. Never treat a buyer claim, a previous
# answer, a stock snapshot, or an example dialogue as a technical source.
MEASURE=re.compile(r'(?<![\d.])(\d+(?:\.\d+)?(?:\s*[-—–~～至到]\s*\d+(?:\.\d+)?)?)\s*'
                   r'([KMGT]i?B/s|[KMGT]Bps|[KMGT]bit/s|[KMGT]bps|[KMGT]i?B|[KMGT]|小时|分钟|倍|核)(?![a-zA-Z])',re.I)
FORBIDDEN=re.compile(r'保底|稳上|肯定能|一定能|至少能|绝对不会|随时可拍|成功发货|已经到账|(?:还能用|用到|截止到)\d|'
                     r'已.{0,5}(?:办理|代办|续好|发出|保留|留好)|我.{0,5}(?:稍后|回头|再核实|查完|查一下).{0,5}(?:回复|告诉|联系|给你)|'
                     r'(?:剩余|还剩|剩下|可用余额|余量为|余量是)\s*\d|历史参考记录如下|(?:^|\s)root\s*[:=]',re.I)


def quantity(match):
    value=re.sub(r'\s+','',match[1])
    value=re.sub('[-—–~～至到]','–',value)
    unit=match[2]
    if unit.lower() in ('tb','t'):
        unit='TB'
    elif unit.lower().endswith(('bit/s','bps')) and 'B' not in unit:
        unit=unit[0].upper()+'bps'
    elif unit.endswith('Bps'):
        unit=unit[0].upper()+'B/s'
    return value,unit


def checked_prose(text,payload):
    """Mask only supported static measures for the separate commercial gate."""
    material=payload.get('consultation','')
    state=payload.get('focus',{})
    context=payload.get('context',[])
    domain=state.get('topic')
    product=payload.get('subject','')
    # Refusing to guarantee a result must not invalidate the evidence in that
    # sentence. Never mask positive claims in the next clause.
    refusal=re.sub(r'(?:不是|并非|不作|不做|没有|不能|没法|无法|不)(?:给你|作为|当作|算作|做|作)?保底','非承诺',text)
    if FORBIDDEN.search(refusal) or re.search(r'我(?:去|再|帮你)?(?:核实|查查|查一下|问问)(?:一下)?[。！! ]*$',text):
        return text,'不能承诺效果、交易结果或稍后跟进'
    if re.search(r'(?:报价|价格|售价|单价|只要|租金|总共|合计|一共|费用|收费|实付|每台|一台)\s*(?:为|是|收)?\s*[0-9一二三四五六七八九十]',text):
        return text,'价格由 NC 实时核对'
    if families(text)-families(product):
        return text,'仅回答当前咨询机型'
    if domain=='site' and len(state.get('sites',[]))==1:
        if any(s!=state['sites'][0] for _,_,s in nc_memory.site_mentions(text)):
            return text,'请核对当前站点'
    if '不能同时' in material and re.search('同时|共用|共享|双工',payload['combined']):
        if not re.search('共享|共用|不能|不行|没法|无法|不能够|不可以|做不到|占用',text) or re.search('没核实|不清楚|可以同时各跑满',text):
            return text,'请说明上下行共享带宽的影响'
    sources=[material]
    # A shop-reviewed correction wins over historical numeric values.
    reviewed=any(body==material and title.startswith(('站点知识 · PT ','服务器测速 · Netcup ')) for title,body in context)
    if domain=='site' and not reviewed:
        sources.extend(payload.get('site_references',{}).values())
    for title,body in context:
        if title==product and domain!='site':
            sources.append(body)
        if not reviewed and title.startswith('站点知识 · ') and domain in ('site','accounting'):
            sources.append(body)
        if not reviewed and title.startswith('服务器测速 · ') and domain=='bench':
            sources.append(body)
        if title.startswith('刷流效果 · ') and domain=='estimate':
            sources.append(body)
    numbers={quantity(m) for src in sources for m in MEASURE.finditer(unicodedata.normalize('NFKC',src))}
    # A number from a previous buyer message never authorises a new claim.
    variable=re.search('浮动|不一定|看种|取决|不同|不一样|热度|变化|波动|不保证|不能保证|每天.*种子|看每天|不是保底|没法保证',text)
    estimate=re.search('大概|估|约|左右|参考|经验|一般|通常|差不多',text)
    def verified(m):
        value,unit=quantity(m)
        if (value,unit) not in numbers:
            if (domain=='estimate' and unit=='TB' and estimate and variable
                    and (value,unit) in targets and re.search('下限|上限|范围|区间',text)
                    and any(u=='TB' and '–' in v and value in v.split('–') for v,u in numbers)):
                return '估算边界'
            return m[0]
        if '–' in value and unit=='TB' and not (estimate and variable):
            return m[0]
        return '数值'
    # Exclude the exact model identifier from the unit parser (RS1000 G9.5).
    text=re.sub(re.escape(product),'机型',text,flags=re.I) if product else text
    targets={quantity(m) for m in MEASURE.finditer(payload['combined'])}
    def check(m):
        if (quantity(m) in targets and quantity(m)[1]=='TB'
                and re.search(r'(?:不能|无法|不敢|没法|不)保证(?:能刷到|能上传|能达到)?\s*$',text[:m.start()])
                and not re.search('能达到|能刷到|可以达到',text[m.end():])):
            return '目标'
        return verified(m)
    # Match '60T 到 90T' as one range just like '60–90 TB'.
    text=re.sub(r'(\d+)\s*(?:TB|T)\s*([-—–~～至到])\s*(?=\d+\s*TB?(?![a-z]))',r'\1\2',text,flags=re.I)
    masked=MEASURE.sub(check,text)
    if MEASURE.search(masked):
        return masked,'请核对当前资料的数字、单位及估算条件'
    masked=re.sub(r'一天(?=大概|没有|能跑|能传|能刷|的上传|可以上传|能上传|跑多少)','每日',masked)
    masked=re.sub(r'(?:就是|相当于|指的是|可以理解为|是)一台(?=(?:远程|用来|用作|能|可以|放在|高速|服务器))','属于',masked)
    masked=re.sub(r'一个月(?=大概|约|估|能传|能刷|上传)','按月',masked)
    masked=re.sub(r'(?:不是|并非|不能当作|不能作为)保底','非承诺',masked)
    if '满流量' in material:
        masked=re.sub('(?:按|如果是|以|假设|按这款|假如是)满流量(?=估|来|算|的|情况|为)','按额度',masked)
    # Only remove the negative modal, not the rest of the sentence.
    masked=re.sub('(?:不能|没法|无法|不敢|不|不能给你|不能向你|不作|不能做出)(?:绝对)?保证|不能打包票|无法承诺','无法确定',masked)
    return masked,''
