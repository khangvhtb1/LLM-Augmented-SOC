import argparse,json,time
from pathlib import Path
from victim import emit
D=Path(__file__).resolve().parent
LOG='/var/log/soc-lab-replay/kb2-web-f.jsonl'
ids=list(json.loads((D/'ids.json').read_bytes()))
names=['SQLi','XSS','Traversal','Upload']
import sys,os,stat,fcntl,hashlib
from datetime import datetime,timezone,timedelta

def read_session():
 return json.loads((D/'session.json').read_bytes())

def logged(session):
 sent=set()
 fd=os.open(LOG,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,'r',encoding='utf8') as log:
  st=os.fstat(fd)
  if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:raise ValueError('Log không hợp lệ')
  fcntl.flock(fd,fcntl.LOCK_SH)
  for line in log:
   try:m=json.loads(line)
   except ValueError:continue
   if isinstance(m,dict) and m.get('run')==session['run'] and m.get('sample') in ids:
    sent.add(m['sample'])
 return sent

def menu():
 while True:
  s=read_session()
  sent=logged(s)
  active=time.time()<s['expires']
  end=datetime.fromtimestamp(s['expires'],timezone(timedelta(hours=7)))
  print()
  print('KB2  |  WEB-F                         Đã ghi %d/8'%len(sent))
  print('Phiên còn hiệu lực' if active else 'Phiên đã hết hạn', ' | ',end.strftime('%d/%m/%Y %H:%M:%S ICT'))
  if not active:print('Nhấn N để xem cách tạo phiên mới.')
  print('─'*54)
  for i,k in enumerate(ids):
   group=['SQL Injection','XSS','Directory Traversal','File Upload'][i//2]
   print(f' {i+1}   {group:20} {k}    '+('Đã ghi log' if k in sent else 'Chưa gửi'))
  print('─'*54)
  print(' N   Tạo phiên mới 24 giờ để gửi lại')
  print(' R   Cập nhật phiên           0   Thoát')
  choice=input('Chọn một gói (1–8) > ').strip().lower()
  if choice in ('0','q'):return
  if choice in ('r',''):continue
  if choice=='n':
   if os.getenv('KB2_WINDOWS_MENU')!='1':
    print('Mở menu từ PowerShell trên Windows để dùng phím N:')
    print(r'powershell -ExecutionPolicy Bypass -File C:\Users\lab\SOC-Lab\kb2_menu.ps1')
    continue
   print('Chờ SOC xử lý xong gói trước. Phiên mới thay phiên hiện tại và giữ lịch sử.')
   if input('Tạo phiên mới 24 giờ? [y/N] ').strip().lower()=='y':
    raise SystemExit(42)
   continue
  if choice not in list('12345678'):
   print('Lựa chọn không hợp lệ.')
   continue
  k=ids[int(choice)-1]
  if not active or k in sent:
   print('Không gửi. Phiên hết hạn hoặc gói đã ghi trong phiên.')
   continue
  if input(f'Gửi gói {choice} ({k})? [y/N] ').strip().lower()!='y':
   print('Đã hủy.')
   continue
  if read_session()!=s or time.time()>=s['expires']:
   print('Phiên đã thay đổi hoặc hết hạn. Chọn lại gói.')
   continue
  result=emit(LOG,s['run'],k)
  print(k,result,'| Đã ghi log cục bộ. Kiểm tra SOC trước khi gửi tiếp.' if result=='APPENDED' else '| Gói đã ghi trước đó.')

p=argparse.ArgumentParser()
p.add_argument('--menu',action='store_true')
p.add_argument('--list',action='store_true')
p.add_argument('number',type=int,choices=range(1,9),nargs='?')
p.add_argument('--send',action='store_true')
p.add_argument('--status',action='store_true')
a=p.parse_args()
if a.menu or a.list:
 if a.send or a.status or a.number is not None or (a.menu and a.list):p.error('Use --menu or --list alone')
if a.menu or (len(sys.argv)==1 and sys.stdin.isatty()):
 try:menu()
 except (KeyboardInterrupt,EOFError):print()
 except (ValueError,OSError,KeyError) as err:p.error(str(err))
 raise SystemExit()
if a.status:
 if a.send or a.number is not None:p.error('Use --status alone')
 from datetime import datetime,timezone,timedelta
 import hashlib
 b=(D/'session.json').read_bytes()
 s=json.loads(b)
 left=max(0,int(s['expires']-time.time()))
 print('ACTIVE' if left else 'EXPIRED','expires',datetime.fromtimestamp(s['expires'],timezone(timedelta(hours=7))).isoformat(),'seconds_remaining',left)
 print('SHA256',hashlib.sha256(b).hexdigest())
 raise SystemExit()
if a.number is None:
 if a.send:p.error('Select a number 1-8')
 for i,k in enumerate(ids):print(i+1,names[i//2],k)
else:
 k=ids[a.number-1]
 if not a.send:print('PREVIEW',k,LOG)
 else:
  s=json.loads((D/'session.json').read_bytes())
  if not time.time()<s['expires']:p.error('Session expired')
  print(k,emit(LOG,s['run'],k),'Local log only. Verify SOC receipt separately.')
