#!/usr/bin/env python3
"""Cloud-hosted classroom quiz pilot, Python 3.10+. Single replica."""
import argparse, getpass, hashlib, hmac, json, os, secrets, socket, threading, time, random, re
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from datetime import datetime, timezone
BASE=Path(__file__).resolve().parent
BUILTIN=json.loads((BASE/'builtin.json').read_text(encoding='utf-8'))
DATA=Path(os.environ.get('QUIZ_DATA_DIR') or os.environ.get('RAILWAY_VOLUME_MOUNT_PATH') or BASE)/'classroom_data.json'; lock=threading.RLock(); sessions={}; rooms={}; attempts={}; join_attempts={}
SUBS=['國文','數學','自然','社會']; PUBS=['通用','康軒','南一','翰林']; SEMS=['上學期','下學期','未分類']
def hashpin(pin,salt=None):
    salt=salt or secrets.token_hex(16); return salt+':'+hashlib.pbkdf2_hmac('sha256',pin.encode(),bytes.fromhex(salt),160000).hex()
def check(pin,encoded): return hmac.compare_digest(hashpin(pin,encoded.split(':')[0]),encoded)
def persist():
    tmp=DATA.with_suffix('.tmp'); tmp.write_text(json.dumps(db,ensure_ascii=False,indent=2),encoding='utf-8'); os.replace(tmp,DATA)
def need(cond,msg='操作不允許'): 
    if not cond: raise ValueError(msg)
def clean(v,n=30): return str(v or '').strip()[:n]
def validq(q):
    g=q.get('grade'); s=q.get('subject'); p=q.get('publisher'); sem=q.get('semester') or '未分類'; lesson=clean(q.get('lesson'),40); text=clean(q.get('question'),1500); opts=q.get('options'); a=q.get('answer');
    need(type(g)==int and 1<=g<=6 and s in SUBS and p in PUBS and sem in SEMS and text and isinstance(opts,list) and len(opts)==4 and all(isinstance(x,str) and 0<len(x)<=500 for x in opts) and len(set(opts))==4 and type(a)==int and 0<=a<4,'題庫格式不正確'); return dict(grade=g,subject=s,publisher=p,semester=sem,lesson=lesson,question=text,options=opts,answer=a,explanation=clean(q.get('explanation'),1500))
def user(token):
    s=sessions.get(token); return s if s and s['expires']>time.monotonic() and (s['role']=='teacher' or s['id'] in db['students']) else None
def teacher(u): need(u and u['role']=='teacher','請先登入教師帳號')
def host(r,u): teacher(u); need(r['owner']==u['token'],'只有建立房間的老師可以控制')
def getroom(code): r=rooms.get(str(code)); need(r is not None,'房間不存在或伺服器已重新啟動'); return r
def reveal(r):
    for p in r['players'].values():
        if p['selected'] is None:p['combo']=0
        p['shown']=p['score']
    r['phase']='reveal'
def advance_time(r):
    if r['phase']=='question' and (time.monotonic()>=r['deadline'] or (r['players'] and all(p['selected'] is not None for p in r['players'].values()))): reveal(r)
def next_question(r):
    if r['index']+1>=len(r['questions']):
        r['phase']='finished';r['finishedAt']=time.monotonic(); now=datetime.now(timezone.utc).isoformat(); c=r['config'];
        for p in r['players'].values():
            if p['id'] and p['id'] in db['students']:
                rec=dict(c,nick=p['nick'],className=p['className'],studentId=p['id'],actual=len(r['questions']),score=p['score'],correct=p['correct'],best=p['best'],at=now,mode='live');db['records'].append(rec)
        db['records']=db['records'][-20000:];persist();return
    r['index']+=1;r['phase']='question';r['deadline']=time.monotonic()+r['config']['seconds'];
    for p in r['players'].values():p['selected']=None

def state(r,u,pt):
    advance_time(r); ishost=bool(u and u['role']=='teacher' and u['token']==r['owner']); p=r['players'].get(pt); q=None
    if r['phase'] in ('question','reveal'):
        raw=r['questions'][r['index']];q={k:raw[k] for k in ('question','options','subject')};
        if r['phase']=='reveal':q.update(answer=raw['answer'],explanation=raw['explanation'])
    # Do not expose individual scores until reveal (would disclose answer correctness).
    players=[dict(nick=x['nick'],className='',score=x['shown'] if r['phase']=='question' else x['score'],answered=x['selected'] is not None) for x in r['players'].values()];players.sort(key=lambda x:-x['score'])
    if r['phase']!='question':
        for x in r['players'].values():x['shown']=x['score']
    return dict(phase=r['phase'],index=r['index'],total=len(r['questions']),seconds=r['config']['seconds'],left=max(0,r.get('deadline',0)-time.monotonic()) if r['phase']=='question' else 0,question=q,selected=p['selected'] if p else None,players=players,host=ishost)
def dispatch(action,d,u,ip,token):
    now=time.monotonic()
    for k,v in list(sessions.items()):
        if v['expires']<=now:sessions.pop(k,None)
    for k,r0 in list(rooms.items()):
        if now-r0['created']>14400 or (r0['phase']=='finished' and now-r0.get('finishedAt',now)>1800):rooms.pop(k,None)
    for bucket in (attempts,join_attempts):
        for k,v in list(bucket.items()):
            if not v or now-v[-1]>900:bucket.pop(k,None)
    if action=='login':
        need(len(sessions)<10000,'目前登入人數已達上限');now=time.monotonic();id=clean(d.get('id'));key='account:'+id;recent=[x for x in attempts.get(key,[]) if now-x<60];globalkey='ip:'+ip;iprecent=[x for x in attempts.get(globalkey,[]) if now-x<60];need(len(recent)<8 and len(iprecent)<120,'登入嘗試過多，請稍後再試');attempts[key]=recent+[now];attempts[globalkey]=iprecent+[now];pin=clean(d.get('pin'),200)
        if id=='teacher':need(check(pin,db['teacher']),'帳號或密碼不正確');s=dict(role='teacher',id=id,nick='老師')
        else:
            st=db['students'].get(id);need(st and check(pin,st['hash']),'帳號或 PIN 不正確');s=dict(role='student',id=id,nick=st['nick'],className=st['className'])
        s['token']=secrets.token_urlsafe(32);s['expires']=now+43200;sessions[s['token']]=s;attempts.pop(key,None);return {k:v for k,v in s.items() if k!='expires'}
    if action=='logout':sessions.pop(token,None);return {}
    if action=='teacher':teacher(u);return dict(students=[dict(id=k,nick=v['nick'],className=v['className']) for k,v in db['students'].items()],records=db['records'])
    if action=='addStudent':
        teacher(u);id=clean(d.get('id'));nick=clean(d.get('nick'),20);cl=clean(d.get('className'));pin=clean(d.get('pin'),200);need(re.fullmatch(r'[A-Za-z0-9_-]{1,30}',id) and id!='teacher' and nick and cl and 8<=len(pin)<=128,'學生資料不正確（密碼至少 8 字元）');need(id not in db['students'],'帳號已存在');db['students'][id]=dict(nick=nick,className=cl,hash=hashpin(pin));persist();return {}
    if action=='deleteStudent':teacher(u);db['students'].pop(clean(d.get('id')),None);persist();return {}
    if action=='bank':
        teacher(u);qs=d.get('questions');need(isinstance(qs,list) and len(qs)<=30000,'題庫格式不正確');db['bank']=[validq(q) for q in qs];persist();return dict(count=len(db['bank']))
    if action=='ranks':
        # Only logged-in school accounts can view official student rankings; teacher sees all, students see their own class.
        need(u,'請先登入學生或教師帳號');return dict(records=[{k:v for k,v in r.items() if k!='studentId'} for r in db['records'] if u['role']=='teacher' or r['className']==u['className']])
    if action=='create':
        teacher(u);g=d.get('grade');ss=d.get('subjects');pub=d.get('publisher');sem=d.get('semester','');lesson=clean(d.get('lesson'),40);seconds=d.get('seconds');num=d.get('num');need(type(g)==int and 1<=g<=6 and isinstance(ss,list) and ss and all(s in SUBS for s in ss) and pub in PUBS and sem in SEMS+[''] and seconds in (10,15,20,30) and num in (5,10,15,20),'房間設定不正確');
        pool=[q for q in BUILTIN+db['bank'] if q['grade']==g and q['subject'] in ss and q['publisher']==pub and (not sem or q.get('semester','未分類')==sem) and (not lesson or q.get('lesson')==lesson)];need(pool,'伺服器沒有符合設定的題目，請同步自訂題庫或改選通用題庫');need(len(rooms)<200,'房間已達上限，請稍後再試');code=str(secrets.randbelow(900000)+100000)
        while code in rooms:code=str(secrets.randbelow(900000)+100000)
        qs=[]
        for q in random.sample(pool,min(num,len(pool))):
            indices=random.sample(range(4),4);qs.append(dict(q,options=[q['options'][i] for i in indices],answer=indices.index(q['answer'])))
        rooms[code]=dict(owner=u['token'],created=now,viewToken=secrets.token_urlsafe(24),config=dict(grade=g,subjects=ss,publisher=pub,semester=sem,lesson=lesson,seconds=seconds,num=num),phase='lobby',index=-1,questions=qs,players={});return dict(code=code,viewToken=rooms[code]['viewToken'])
    if action=='myProfile':
        need(u and u['role']=='student','請登入學生帳號');rows=[x for x in db['records'] if x['studentId']==u['id']];return dict(nick=u['nick'],className=u['className'],xp=sum(x['correct']*20+10 for x in rows),coins=sum(x['correct']*5+(20 if x['correct']==x['actual'] else 0) for x in rows),games=len(rows),perfect=sum(x['correct']==x['actual'] for x in rows),combo=max([x.get('best',0) for x in rows]+[0]))
    r=getroom(d.get('code')); pt=str(d.get('playerToken',''))
    if action=='join':
        need(u and u['role']=='student','請先登入學生帳號');recent=[x for x in join_attempts.get(u['id'],[]) if now-x<60];need(len(recent)<12,'加入房間次數過多');join_attempts[u['id']]=recent+[now];need(r['phase']=='lobby','競賽已開始，無法中途加入');need(len(r['players'])<60,'房間人數已滿（60 人）');sid=u['id'] if u and u['role']=='student' else None;nick=u['nick'] if sid else clean(d.get('nick'),20);cl=u['className'] if sid else '';need(nick,'請輸入訪客暱稱或登入學生帳號');need(not any((sid and p['id']==sid) or (not sid and p['nick']==nick) for p in r['players'].values()),'該玩家已在房間');pt=secrets.token_urlsafe(24);r['players'][pt]=dict(id=sid,nick=nick,className=cl,score=0,shown=0,correct=0,combo=0,best=0,selected=None);return dict(code=d['code'],playerToken=pt)
    if action=='state':
        ishost=bool(u and u['role']=='teacher' and u['token']==r['owner'])
        isplayer=bool(u and pt in r['players'] and r['players'][pt]['id']==u['id'])
        spectator=hmac.compare_digest(str(d.get('viewToken','')),r['viewToken'])
        need(ishost or isplayer or spectator,'房間僅供已加入的學生、老師及授權投影使用')
        return state(r,u,pt if isplayer else '')
    if action=='leave':
        if r['phase']=='lobby' and u and pt in r['players'] and r['players'][pt]['id']==u['id']:r['players'].pop(pt)
        return {}
    if action=='start':host(r,u);need(r['phase']=='lobby' and r['players'],'請至少等一位學生加入');next_question(r);return {}
    if action=='next':host(r,u);advance_time(r);need(r['phase'] in ('question','reveal'),'競賽已結束或尚未開始');
    if action=='next':
        if d.get('phase')=='question':
            if r['phase']=='question':reveal(r)
        elif r['phase']=='reveal':next_question(r)
        return {}
    if action=='answer':
        advance_time(r);p=r['players'].get(pt);need(p and u and p['id']==u['id'] and r['phase']=='question' and d.get('index')==r['index'] and p['selected'] is None,'本題已結束或已答題');c=d.get('choice');need(type(c)==int and 0<=c<4,'答案不正確');p['selected']=c;q=r['questions'][r['index']];
        if c==q['answer']:
            p['correct']+=1;p['combo']+=1;p['best']=max(p['best'],p['combo']);left=max(0,r['deadline']-time.monotonic());p['score']+=100+int(50*left/r['config']['seconds'])+min(50,(p['combo']-1)*10)
        else:p['combo']=0
        advance_time(r);return {}
    raise ValueError('未知操作')
class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup();self.connection.settimeout(15)
    def end_headers(self):
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('X-Frame-Options','DENY')
        self.send_header('Permissions-Policy','camera=(), microphone=(), geolocation=()')
        self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        super().end_headers()
    def sendjson(self,status,obj):
        b=json.dumps(obj,ensure_ascii=False).encode();self.send_response(status);self.send_header('Content-Type','application/json; charset=utf-8');self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
    def do_GET(self):
        if urlsplit(self.path).path=='/health':self.sendjson(200,{'ok':True});return
        if urlsplit(self.path).path not in ('/','/index.html'):self.send_error(404);return
        b=(BASE/'index.html').read_bytes();self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Content-Length',str(len(b)));self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(b)
    def do_POST(self):
        try:
            origin=self.headers.get('Origin');host_header=self.headers.get('Host','');need(not origin or urlsplit(origin).netloc==host_header or urlsplit(origin).netloc==os.environ.get('RAILWAY_PUBLIC_DOMAIN'),'不允許跨網站操作');need(self.headers.get('Content-Type','').split(';')[0]=='application/json','請使用 JSON');path=urlsplit(self.path).path;need(path.startswith('/api/'),'未知操作');length=int(self.headers.get('Content-Length','0'));need(0<=length<=15_000_000,'請求過大');d=json.loads(self.rfile.read(length) or b'{}');need(isinstance(d,dict),'格式錯誤');token=self.headers.get('Authorization','').removeprefix('Bearer ')
            with lock:result=dispatch(path[5:],d,user(token),self.client_address[0],token)
            self.sendjson(200,result)
        except ValueError as e:self.sendjson(400,{'error':str(e) or '格式錯誤'})
        except (TypeError,KeyError,AttributeError):self.sendjson(400,{'error':'請求格式錯誤'})
        except Exception as e: print('Server error:',e);self.sendjson(500,{'error':'伺服器內部錯誤'})
    def log_message(self,format,*args):pass
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--port',type=int,default=int(os.environ.get('PORT','8765')));ap.add_argument('--host',default='0.0.0.0');args=ap.parse_args()
    if os.environ.get('RAILWAY_ENVIRONMENT') and not (os.environ.get('RAILWAY_VOLUME_MOUNT_PATH') or os.environ.get('QUIZ_DATA_DIR')):raise SystemExit('Please attach a persistent Railway volume before deploying.')
    DATA.parent.mkdir(parents=True,exist_ok=True)
    if DATA.exists():db=json.loads(DATA.read_text(encoding='utf-8'))
    else:
        pin=os.environ.get('QUIZ_TEACHER_PIN');need(pin and 12<=len(pin)<=128 and pin==pin.strip(),'請設定 QUIZ_TEACHER_PIN 環境變數（12 至 128 字元，不含首尾空白）');db=dict(teacher=hashpin(pin),students={},records=[],bank=[]);persist()
    print(f'高毅知識王公開測試版已啟動，監聽 {args.port}；請以 HTTPS 反向代理公開。',flush=True)
    ThreadingHTTPServer((args.host,args.port),Handler).serve_forever()
