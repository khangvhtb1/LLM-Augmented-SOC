#!/usr/bin/env python3
"""Operator-only terminal. Opening the menu does not generate a FIM event."""
from pathlib import Path
import os,sys,subprocess,stat,json
BASE=Path('/opt/soc-lab-evidence/MOCK-scenarios')
LAB=BASE/'kb3-v5-validation'
APP=Path(__file__).resolve().parent
def safe():
 if os.getuid()==0:raise SystemExit('Dùng tài khoản lab thường, không dùng root.')
 if not BASE.is_dir() or BASE.resolve()!=BASE or LAB.is_symlink():raise SystemExit('Kiểm tra thư mục lab, không dùng liên kết.')
 if BASE in APP.parents or BASE==APP:raise SystemExit('Đặt menu ngoài vùng được giám sát.')
 for p in (APP,APP/'permission.py',APP/'asset_inventory.json'):
  st=p.lstat()
  if st.st_uid!=os.getuid() or stat.S_ISLNK(st.st_mode) or st.st_mode&0o022:raise SystemExit('Kiểm tra quyền bộ demo.')
def main():
 safe()
 os.umask(0o077)
 while True:
  print('''
KB3 · FIM-V5 P2
1. FIM-01 - Restricted resource
2. FIM-02 - Public resource
3. FIM-03 - Unknown policy
4. Xem trạng thái tài nguyên
5. Khôi phục trạng thái ban đầu
0. Thoát''')
  try:
   k=input('Chọn mục > ').strip()
   if k=='0':break
   if k not in ('1','2','3','4','5'):continue
   safe()
   action={'4':'status','5':'recover'}.get(k,'run')
   args=[sys.executable,'-B',str(APP/'permission.py'),action,str(LAB)]
   if action=='run':
    print('Cấp quyền đọc cho others trong 8 giây, sau đó tự khôi phục 0640.')
    args+=['--case','FIM-0'+k,'--hold','8']
   if action!='status' and input('Gõ KB3 để xác nhận > ').strip()!='KB3':continue
   if subprocess.run(args,cwd=APP).returncode:print('Kiểm tra trạng thái bằng mục 4.')
  except (EOFError,KeyboardInterrupt):break
if __name__=='__main__':main()
