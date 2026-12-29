"""Only read the selected seller's locally stored conversations. No network."""
import argparse, collections, datetime, json, os, pathlib, re, sqlite3, unicodedata
P=pathlib.Path
DROP=re.compile(r'密码|密钥|卡密|验证码|口令|账号[:：]|收件|收货|手机号|姓名|邮箱|地址|链接|微信|支付宝|电邮|发货成功|私钥|端口|管理面板|用户名|订单号|快递|电话|车牌|服务器编号|号机|\d{5}|[a-z0-9_-]{13,}|@|://|www\.|[a-z0-9]+\.[a-z]{2,}|(?:\d+\.){2}|[a-f0-9:]{3,}:[a-f0-9:]+|pass|secret|token|bearer|cookie|api.?key|ssh|root[:：]|qq|vx|tg号|\u200b',re.I)
def clean(text):
    s=unicodedata.normalize('NFKC',text or '').strip()
    if not s or len(s)>240 or DROP.search(re.sub(r'\s+','',s)) or re.fullmatch('[a-zA-Z0-9+/=_-]{6,}',s):
        return ''
    return ' '.join(s.split())
def day(ms):
    return datetime.datetime.fromtimestamp(ms/1000,datetime.timezone(datetime.timedelta(hours=8))).date().isoformat() if ms else None
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('db',type=P)
    p.add_argument('--account',required=True)
    p.add_argument('--out',type=P,help='omit for counts only. Use a new private directory.')
    args=p.parse_args()
    os.umask(0o077)
    db=sqlite3.connect(args.db.resolve(strict=True).as_uri()+'?mode=ro',uri=True)
    db.executescript('PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN;')
    source=""" FROM chat_messages m JOIN chat_sessions s ON m.cookie_id=s.cookie_id AND m.chat_id=s.chat_id
         WHERE m.cookie_id=? AND s.account_role='seller'"""
    params=(args.account,)
    n,total,start,end=db.execute('SELECT COUNT(DISTINCT m.chat_id),COUNT(*),min(m.sent_at),max(m.sent_at)'+source,params).fetchone()
    print('本地卖家会话',n,'消息',total,'北京时间',day(start),day(end))
    if not args.out or n==0:
        return
    args.out.mkdir(mode=0o700,exist_ok=False)
    rows=db.execute('SELECT m.chat_id,m.sent_at,m.direction,m.content,m.message_type,m.status'+source+' ORDER BY m.chat_id,m.sent_at,m.id',params)
    labels={'带宽':'上行|下行|带宽|跑满','站规':'馒头|憨憨|黑盒|白盒|限速|vip|会员|备案|HR|MT','效果':'上传|入账|刷多少','售后':'不会|怎么用|教程|配置|RSS','租期':'几号|到期|续租|续费','询价':'多少|价格|有货|现货'}
    counts=collections.Counter()
    omitted=0
    prev=None
    segment=0
    with (args.out/'review.jsonl').open('x',encoding='utf8') as f:
        thread=[]
        def flush():
            if not thread:return
            tag=next((k for k,r in labels.items() if re.search(r,' '.join(x[1] for x in thread if x[0]=='买家'),re.I)),'其他')
            counts[tag]+=1
            print(json.dumps(dict(group=segment,topic=tag,turns=thread,approved=False),ensure_ascii=False),file=f)
            thread.clear()
        for chat,stamp,direction,body,kind,status in rows:
            if chat!=prev or stamp-last>1800000:flush()
            prev,last=chat,stamp
            msg=clean(body) if kind=='text' and (direction,status) in [('incoming','received'),('outgoing','sent')] else ''
            if not msg:
                omitted+=1
                flush()
                continue
            if not thread:segment+=1
            thread.append(['买家' if direction=='incoming' else '卖家',msg])
        flush()
    print('过滤条数',omitted,'待审分段',dict(counts),'须在本机人工复查残留隐私，不得自动发布。')
if __name__=='__main__': main()
