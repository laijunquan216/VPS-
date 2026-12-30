"""Merchant-owned context, independent of provider, checkout and message delivery."""
import json
import re
import sqlite3
from uuid import uuid4

from flask import abort, flash, redirect, render_template, request, url_for

import nc_support as support

TABS = dict(store='商家背景',product='商品资料',traffic='流量规则',policy='销售策略',
            site='站点知识',bench='服务器测速',results='刷流效果',research='联网与审核',software='软件知识',support='售后服务',persona='沟通习惯',case='优秀案例与纠错',preview='上下文预览')
FIELDS = {
    'persona': [('body', '身份、语气与回复习惯', 1500)],
    'product': [('title', '型号（与 NC 分组同名可预览库存）', 80), ('spec', '配置与预装环境', 500),
                ('price', '参考价格与租期', 200), ('traffic', '流量与限速', 500), ('body', '适用场景与注意事项', 600)],
    'policy': [('title', '策略名称', 80), ('body', '执行原则', 800)],
    'case': [('title', '买家说法（多个说法用竖线 | 分隔）', 200), ('body', '参考回复', 600)],
}
LIBRARY=('store','traffic','site','software','support','bench','results')
for section in LIBRARY:
    FIELDS[section]=[('title','标题与关键词',100),('body','公开资料',2000)]
DEFAULTS = {
    'persona': dict(kind='persona', title='商家人设', body='你是经营 Netcup 服务器出租的闲鱼店铺助手。像卖家一样简短、自然，先回答问题，通常一两句话。沿用已确认的型号和日期，不反复报价，不用每句都反问。听不懂时先问一个简短的问题。'),
    'rs': dict(kind='product', title='RS1000 G9.5', spec='德国，4 核、8 GB、320 GB SSD、2.5 Gbps。可预装 Vertex、qBittorrent、FileBrowser。', price='72 元一个周期，至下一流量重置日，续租同价。', traffic='每月 120 TB 双向高速流量，超额限速至 200 Mbps。', body='适合集中刷流。只有最新可信采样证实未用量时才说「120T 满流量」。限速面板按实际安装情况回答。'),
    'g12': dict(kind='product', title='VPS1000 G12', spec='德国，4 核、8 GB、512 GB SSD、2.5 Gbps。可预装 Vertex、qBittorrent、FileBrowser 和限速面板。', price='每天 2.5 元，20 天起租。', traffic='滚动过去 24 小时累计超过 2 TB 限速至 200 Mbps，不再满足条件后由 Netcup 解除，午夜不清零。', body='适合持续使用或需要更大硬盘的买家。按实际安装状态介绍限速面板，托管前提醒核对 qB 保护分类。'),
}


def seed(kind, key, title, body, scope=''):
    DEFAULTS[key] = dict(kind=kind, title=title, body=body, scope=scope)


seed('store','shop_intro','业务范围','闲鱼店铺提供 Netcup 服务器租用与刷流环境预装，交易沟通留在闲鱼。')
seed('traffic','quota_intro','高速流量与租期','到期日按机型和实际档期核对。流量额度不等于可用余量，不保证某天能刷完。')
seed('site','site_intro','馒头 M-Team VIP','先了解是否开通 VIP，已经说明就不用再问。以站点当前盒子规则、会员权益和备案要求为准。')
seed('software','software_intro','Vertex RSS qB FileBrowser','Vertex 管理订阅，qBittorrent 下载与做种，FileBrowser 管理文件。可预装不代表已经装好。')
seed('support','support_intro','教程 新手 指导','发货后会提供图文教程，遇到问题可在闲鱼问。不发外链，不指引打开站外页面。')
seed('policy', 'priority', '现货推荐', '同型号同价优先推荐最早到期且符合要求的一台。多台才列组合，指定日期先区分起租和到期。无货不催拍。')
seed('policy', 'duration', '嫌租期短', '首次嫌短先解释可用流量，不保证刷完。再次追问更久时直接给更长的可售档期。明确要满月就查实际日期，如实说明。', 'rs')
seed('policy', 'payment', '报价与购买', '同款统一售价，不因天数擅自打折或赠送。买家问怎么交易时说明闲鱼内下单步骤。暂缓购买就停止推销。')
seed('policy', 'renew', '续租和人工接管', '仅按已绑定的买家和机器核对租期，无法唯一匹配时请卖家核实。普通寒暄不要转人工，明确要求人工时尊重接管。')
seed('policy', 'pt', '站点与售后', '先确认站名和会员等级。历史站规只作参考。故障先问具体服务和错误提示，请买家遮挡隐私。')
seed('case', 'short', '不满月啊|时间太短了', '是的，这期不到一个月。要是主要集中刷，可以先看剩余高速流量够不够。', 'rs')
seed('case', 'long', '有满月的吗|有没有时间长一些的|还有更久的吗', '我看下更长的档期。你是想用满一个月，还是有指定的到期日？', 'rs')
seed('case', 'trade', '怎么交易|直接下单吗|怎么拍|拍哪个', '先核对当前商品的型号、价格和到期时间，都合适就可以在闲鱼拍。')
seed('case', 'wait', '好，先不要|先不买了', '好的，需要的时候再找我就行。')
seed('case', 'ack', '嗯|好的|收到', '好的。')
seed('case', 'mt', '馒头可以刷吗|馒头能刷吗', '你是馒头普通用户还是 VIP？先看下对应的盒子规则。')
seed('case', 'sleep', '最长休眠时间', '首次启用先等十几分钟，别反复修改保存 RSS 任务，会重新计时。')
seed('case', 'limit', '怎么恢复高速|半夜会清零吗', '看过去 24 小时的累计用量，午夜不会清零。低于限速条件后由 Netcup 自动解除。', 'g12')


# Editable guidance for new and upgraded shops. Keep seller overrides and deletions.
ADDITIONS = {
    'brief_followups': ('policy','追问只答新增信息','买家问机房只说地点，问内存只报容量。刚说过有教程就别再重复。买家说只用过 qB 时可答“下载做种还是用 qB，订阅交给 Vertex 就行。”'),
    'site_vip_scope': ('site','馒头 VIP 与盒子备案','先弄清楚客户问的是会员权益、备案还是上传统计。VIP 和备案分开核对。客户说“开了”就接着答原问题。说“以后开了呢”仍按假设回答，不修改当前身份。历史速查表不能证明最新规则。'),
    'site_quota': ('site','单种限速 HR 与上传统计','站点单种速度、上传记账上限和服务器总带宽分别计算。站内记账可能低于 qB 实际上传。涉及 HR 时先看站点和具体种子的保种要求，不建议直接删种。'),
    'delivery_training': ('support','预装与教程','买家问“是配完给我吗”，可说明能预装软件，个人订阅需要买家自己设置。只说发货后会提供图文教程，不承诺在哪发送。'),
    'offer_guidance': ('policy','同款不同截止日','首次给一台合适的现货。买家只是问“能用到几号”就答时间，不再逐项介绍机器。没查到原档期先说明情况，不能擅自换档期。'),
}
for key,(kind,title,body) in ADDITIONS.items():
    seed(kind,key,title,body)


# Reviewed public facts only. Keep evidence URLs outside buyer messages.
PT_PUBLIC = {
    'rs_bench': ('bench','RS1000 G9.5 测速资料','同系列公开测速只作参考。德国黑五 SE 版到法兰克福上传约 2.48 Gbps，下载约 2.37 Gbps。另一台同系列到巴黎发送约 2.44 Gbps，接收约 2.04 Gbps。分方向测试不能相加，也不能作为买家机器的保底速度。','rs'),
    'pt_ratio': ('site','分享率 黑盒 白盒 免费种','分享率按站内记账上传除以记账下载。黑盒常涉及下载优惠失效，白盒仍可能有单种限速、三倍统计或 HR。先说下载是否入账和限速，再解释影响。',''),
    'rs_link': ('traffic','RS1000 G9.5 上下行共用带宽','本店这款上下行共用 2.5 Gbps，不能同时各跑满 2.5 Gbps。','rs'),
    'rs_estimate': ('results','RS1000 G9.5 月上传经验','满流量一个周期估计能上传 60–90T，每天种子的数量和大小不一样，实际会有浮动，站内入账还看站规。','rs'),
    'mt_box': ('site','MT 馒头 M-Team 普通用户','馒头是黑盒，普通用户用这台下 Free 种也会计下载。单种上限 1 Gbps，店内建议设 95 MB/s。',''),
    'mt_cap': ('site','MT 上传记账','馒头新种前 72 小时可能限制上传统计，受下载量影响，最多算种子体积的 3 倍。自己发布的种子例外。',''),
    'mt_vip': ('site','馒头 VIP 权益','按店内历史资料，馒头 VIP 不计下载，但仍要看三倍统计限制。单种限速豁免要以当前会员权益为准。',''),
    'hh_box': ('site','憨憨 HH HHanClub 黑盒','憨憨可以按黑盒规则用，普通用户会计下载。按历史资料，VIP 也要限速，单种建议设 95 MB/s。',''),
    'hh_cap': ('site','憨憨 上传记账和 HR','憨憨历史资料记载前 72 小时有三倍上传统计限制，部分种子有 HR，删种前看保种要求。',''),
    'vt_flow': ('software','Vertex 订阅流程','Vertex 定时读订阅，筛选后送到 qB 下载做种。刷流和长期保种分开管理，避免自动删种误删。',''),
    'no_later': ('policy','答复缺失资料','直接回答有依据的部分，不作稍后回复的空头承诺。无案例不编造租客经历。不要给买家发网址。','')
}
for key,values in PT_PUBLIC.items():
    seed(values[0],key,*values[1:])


def initial():
    return {k: dict(v, enabled=True, scope=v.get('scope', '')) for k, v in DEFAULTS.items()}


def read(db):
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='merchant_context'").fetchone():
        row = db.execute('SELECT revision,doc FROM merchant_context WHERE id=1').fetchone()
        if row:
            entries=json.loads(row[1])
            marker=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='merchant_library_v21'").fetchone()
            if not marker or not db.execute('SELECT 1 FROM merchant_library_v21 WHERE version=211').fetchone():
                include_library=not marker and not any(e['kind'] in LIBRARY for e in entries.values())
                titles={normalized(e['title']) for e in entries.values()}
                for k,entry in initial().items():
                    if len(entries)>=300:
                        break
                    if k in ADDITIONS or (include_library and entry['kind'] in LIBRARY):
                        if normalized(entry['title']) not in titles:
                            entries.setdefault(k,entry)
            if not marker or not db.execute('SELECT 1 FROM merchant_library_v21 WHERE version=1260').fetchone():
                titles={normalized(e['title']) for e in entries.values()}
                for key in PT_PUBLIC:
                    if len(entries)<300 and normalized(DEFAULTS[key]['title']) not in titles and (not DEFAULTS[key]['scope'] or DEFAULTS[key]['scope'] in entries):
                        entries.setdefault(key,dict(DEFAULTS[key],enabled=True))
            return row[0], entries
    return 0, initial()


def load(panel):
    if not support.path_for(panel).exists():
        return 0, initial()
    with support.reader(panel) as db:
        return read(db)


def normalized(value):
    return re.sub(r'[，。！？,!?、\s]+', '', value.casefold())


def safe_field(key, size):
    text = support.field(key, size)
    if support.CREDENTIAL.search(text) or re.search(r'https?://|sk-[\w-]{12,}|[\x01-\x08\x0b-\x1f]', text.replace('\r\n','\n')):
        raise ValueError('请移除凭据、联系方式、长号码、链接或控制字符。')
    return text


def persist(db, version, entries):
    db.execute('CREATE TABLE IF NOT EXISTS merchant_context(id INTEGER PRIMARY KEY, revision INTEGER, doc TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS merchant_library_v21(version INTEGER PRIMARY KEY)')
    db.executemany('INSERT OR IGNORE INTO merchant_library_v21 VALUES(?)',[(211,),(1260,)])
    db.execute('INSERT OR REPLACE INTO merchant_context(id,revision,doc) VALUES(1,?,?)',
               (version+1, json.dumps(entries, ensure_ascii=False)))


def public_text(text):
    import nc_memory
    if nc_memory.privacy_reason(text) or re.search(r'卡密|发货成功|已锁定|已付款|订单编号|收件人|服务器编号|号机|[<>]|[\x00-\x08\x0b-\x1f]',text):
        raise ValueError('请去除身份信息、联系方式、交易信息或特殊字符。')
    return text


def import_cases(panel):
    lines=support.field('samples',30000).splitlines()
    if len(lines)>50:
        raise ValueError('每批最多 50 段。')
    scope=request.form.get('scope','')
    with support.writer(panel) as db:
        version,entries=read(db)
        if str(version)!=request.form.get('revision'):
            abort(409)
        if scope and entries.get(scope,{}).get('kind')!='product':
            abort(400)
        seen={normalized(e['title']) for e in entries.values() if e['kind']=='case' and e['scope']==scope}
        count=0
        for i,line in enumerate(lines,1):
            try:
                row=json.loads(line)
                turns=row['turns']
                if row['approved'] is not True or not isinstance(turns,list) or not turns:
                    raise ValueError
                questions=[]
                for role,text in turns:
                    if role not in ('买家','卖家') or not isinstance(text,str) or not text.strip() or '|' in text:
                        raise ValueError
                    text=public_text(text.strip())
                    if role=='买家':
                        questions.append(text)
                    elif questions:
                        title=''.join(questions)
                        questions=[]
                        name=normalized(title)
                        if not name or len(title)>200 or len(text)>600:
                            raise ValueError
                        if name in seen:
                            continue
                        seen.add(name)
                        entries[uuid4().hex]=dict(kind='case',title=title,body=text,scope=scope,enabled=False)
                        count+=1
            except (ValueError,KeyError,TypeError,RecursionError):
                raise ValueError(f'第 {i} 行格式错误、未经确认或仍有敏感内容。整批未导入。') from None
        if not count or len(entries)>300:
            raise ValueError('没有新问答或超出 300 条容量，整批未导入。')
        persist(db,version,entries)
        return count


def research_action(panel):
    import nc_research as web
    token=request.form.get('token','')
    action=request.form.get('action')
    if action=='search':
        web.search(panel,request.form.get('code'),request.form.get('topic'))
        return '请查看检索状态，同一主题 24 小时内复用已有结果。'
    if action not in ('approve','dismiss') or not token:
        abort(400)
    with support.writer(panel) as db:
        row=db.execute("SELECT * FROM pt_search WHERE token=? AND state NOT IN ('done','查询中')",(token,)).fetchone()
        if not row:
            abort(409)
        if action=='approve':
            if row['state']!='待审核':
                abort(400)
            version,entries=read(db)
            if str(version)!=request.form.get('revision'):
                abort(409)
            code,topic=row['code'],row['topic']
            scope=code if code in web.PRODUCTS else ''
            if scope and entries.get(scope,{}).get('kind')!='product':
                raise ValueError('请先配置对应商品。')
            key='review_'+code+'_'+topic
            if key not in entries and len(entries)>=300:
                raise ValueError('已达 300 条资料上限。')
            entries[key]=dict(kind='bench' if scope else 'site',scope=scope,enabled=True,
                title=web.query(code,topic),body=public_text(safe_field('body',320)),
                refs=json.loads(row['refs']),checked=row['stamp'])
            persist(db,version,entries)
        db.execute("UPDATE pt_search SET state='done',hint='' WHERE token=?",(token,))
        return '已纳入资料。' if action=='approve' else '已忽略。'


def save(panel, kind):
    key = request.form.get('key', '')
    action = request.form.get('action')
    with support.writer(panel) as db:
        version, entries = read(db)
        if str(version) != request.form.get('revision'):
            abort(409, '资料已变更，请刷新后重新编辑。')
        if key and entries.get(key, {}).get('kind') != kind:
            abort(400)
        if kind == 'persona' and key != 'persona':
            abort(400)
        if action == 'delete' and key and kind != 'persona':
            if any(e['scope'] == key for e in entries.values()):
                raise ValueError('请先移除或调整关联的策略和案例。')
            del entries[key]
        elif action == 'save':
            entry = {field: safe_field(field, length) for field, _, length in FIELDS[kind]}
            scope = request.form.get('scope', '')
            if scope and (kind not in ('case','policy',*LIBRARY) or entries.get(scope, {}).get('kind') != 'product'):
                abort(400)
            if kind == 'persona':
                entry['title'] = '商家人设'
            if kind in ('bench','results','site'):
                public_text(entry['body'])
                public_text(entry['title'])
            if key.startswith('review_'):
                if scope!=entries[key]['scope'] or entry['title']!=entries[key]['title']:
                    raise ValueError('已审核的规则不可更换主题和型号。')
                public_text(entry['body'])
                entry.update(refs=entries[key]['refs'],checked=entries[key]['checked'])
            title = normalized(entry['title'])
            if not title or (kind == 'case' and any(not normalized(x) for x in title.split('|'))):
                raise ValueError('请填写有效的名称或买家说法。')
            if any(k != key and e['kind'] == kind and e['scope'] == scope and
                   normalized(e['title']) == title for k, e in entries.items()):
                raise ValueError('已有同名资料，请直接编辑。')
            if not key and len(entries) >= 300:
                raise ValueError('最多保存 300 条资料，请先整理已有条目。')
            key = key or uuid4().hex
            entries[key] = dict(entry, kind=kind, scope=scope, enabled=request.form.get('enabled') == '1')
        else:
            abort(400)
        persist(db,version,entries)
        return key


def assemble(entries, product, question, *, sites=None, limit=6500):
    """Include only enabled, in-scope content. Examples never authorize actions."""
    item = entries.get(product, {})
    if item.get('kind') != 'product' or not item.get('enabled'):
        raise ValueError('请选择已启用的商品。')
    q = normalized(question)
    parts = [('业务边界', '库存、价格、租期与流量以实时核验为准。案例仅示范表达。锁定、付款、发货和续租都须由 NC 确认。')]
    if entries['persona']['enabled']:
        parts.append(('商家人设', entries['persona']['body']))
    parts.append((item['title'], '\n'.join(label+' · '+item[name] for name,label,_ in FIELDS['product'][1:])))
    examples, materials = [], []
    for item_key,e in entries.items():
        if not e['enabled'] or e['scope'] not in ('',product):
            continue
        if sites is not None and e['kind'] in ('site','results','case'):
            import nc_memory
            mentioned={name for _,_,name in nc_memory.site_mentions(e['title'])}
            if mentioned and mentioned.isdisjoint(sites):
                continue
        if e['kind'] in (*LIBRARY,'policy'):
            corpus=normalized(e['title']+e['body'])
            score=sum(1 for i in range(len(q)-1) if q[i:i+2] in corpus)
            if e['kind'] in ('bench','results') and not score:
                continue
            if item_key.startswith('review_'):
                import nc_research as web, nc_memory
                if web.subject(question,nc_memory.site_name(question),product)!=tuple(item_key.split('_')[1:]):
                    continue
                score+=1000
            materials.append((score,TABS[e['kind']]+' · '+e['title'],e['body']))
        if e['kind'] == 'case':
            score = max((1000 if x == q else len(x) if len(x)>1 and x in q else 0)
                        for x in normalized(e['title']).split('|'))
            if score:
                examples.append((score, bool(e['scope']), e['title'], e['body']))
    parts.extend(('参考案例 · '+title, body) for _,_,title,body in sorted(examples, reverse=True)[:3])
    budget=limit-sum(len(k)+len(v) for k,v in parts)
    for _,title,body in sorted(materials,key=lambda r:-r[0]):
        if budget<len(title)+50:
            break
        parts.append((title,body[:budget-len(title)]))
        budget-=len(title)+len(body)
    return parts


def preview(panel, entries, product, question):
    import nc_sales
    parts = assemble(entries, product, question)
    now, doc, groups, _, warnings = nc_sales.context(panel)
    def model_name(name):
        return ''.join(name.casefold().split())

    matched = [g for g in groups if model_name(g['model']) == model_name(entries[product]['title'])]
    if len(matched) == 1:
        group = matched[0]
        lines = [f'{date} · {count} 台' for key in ('stock','future') for date,count in group[key]]
        parts.append(('分组库存快照 · 北京时间 '+now.strftime('%m-%d %H:%M'),
                      '\n'.join(lines[:6]) if lines else '暂无可售档期。'))
    else:
        warnings.append('未唯一匹配同名分组，未引用库存。')
    draft = nc_sales.answer(panel, question, [], doc, panel.tenant_portal.SITE_NAMES, now,
                            support.settings(panel), allow_ai=False, knowledge_only=True)
    if draft['source'] != nc_sales.MANUAL:
        parts.append(('本地参考 · '+draft['source'], draft['answer']))
    return parts, warnings


def install(panel):
    @panel.app.route('/sales/knowledge', methods=['GET','POST'])
    def sales_knowledge():
        kind = request.args.get('tab', 'product')
        if kind not in TABS:
            abort(404)
        import nc_research as web
        parts, warnings = [], []
        try:
            version, entries = load(panel)
            if request.method == 'POST':
                try:
                    if kind=='research':
                        flash(research_action(panel),'success')
                        return redirect(url_for('sales_knowledge',tab=kind),code=303)
                    if kind=='case' and request.form.get('action')=='import':
                        count=import_cases(panel)
                        flash(f'导入 {count} 条案例，默认停用，请逐条核对。','success')
                        return redirect(url_for('sales_knowledge',tab=kind),code=303)
                    if kind == 'preview':
                        parts, warnings = preview(panel, entries, request.form.get('product'), safe_field('question',300))
                    else:
                        key = save(panel, kind)
                        flash('已保存至知识中心。', 'success')
                        return redirect(url_for('sales_knowledge', tab=kind, _anchor=key), code=303)
                except json.JSONDecodeError:
                    raise
                except ValueError as error:
                    flash(str(error), 'error')
            return render_template('sales_knowledge.html', tabs=TABS, kind=kind, fields=FIELDS.get(kind),
                                   web=web, queue=web.pending(panel) if kind=='research' else [],
                                   entries=entries, revision=version, parts=parts, warnings=warnings,
                                   products={k:e for k,e in entries.items() if e['kind']=='product'})
        except (sqlite3.Error, OSError, json.JSONDecodeError):
            abort(503, '知识中心暂不可用，请检查客服库。')
