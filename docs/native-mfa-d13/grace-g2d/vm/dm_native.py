#!/usr/bin/python3
"""Dedicated native DM fixture. Real greeter/worker/PAM/logind, no synthetic context."""
import importlib.util,json,os,subprocess,sys,time
from pathlib import Path
spec=importlib.util.spec_from_file_location('gui',Path(__file__).with_name('gui_native.py'))
g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
D='/home/admsys/fic-g2d/build/tests/fic_system_mfa_core_driver'
CONFIG={'sddm':'plasmax11','lightdm':'xfce','gdm':'gnome-xorg'}
def run(*args,**kw):return subprocess.run(args,check=True,**kw)
def driver(*args):
 p=run(D,*args,text=True,capture_output=True,env={**os.environ,'FIC_NATIVE_VERIFIED_EXECUTION':'1'})
 if args[0]=='apply-unlock':assert 'apply=1 error=' in p.stdout,p.stdout
 if args[0]=='release-unlock':assert 'release=1 ' in p.stdout,p.stdout
 return p.stdout

def state():return {p.name:p.read_text() for p in Path('/run/fic-mfa-grace').glob(str(g.uid())+'-*')}
def screen(label):
 text=g.screen(label)
 if (g.B/'dm').exists() and (g.B/'dm').read_text()=='gdm':
  from PIL import Image,ImageOps
  im=ImageOps.grayscale(Image.open(g.OUT/(label+'.png')))
  im=im.resize((im.width*3,im.height*3)).point(lambda x:255 if x>160 else 0)
  path=g.OUT/(label+'-ocr.png');im.save(path)
  extra=subprocess.check_output(['tesseract',str(path),'stdout','-l','eng+rus','--psm','11'],text=True,stderr=subprocess.DEVNULL)
  print(extra.strip(),flush=True)
  text+='\n'+extra.lower()
 return text
def wait_active():
 deadline=time.monotonic()+50
 while time.monotonic()<deadline:
  try:
   sid=g.active()
   desktop=(g.B/'desktop').read_text()
   expected={'plasmax11':'plasmashell','xfce':'xfce4-session','gnome-xorg':'gnome-shell'}[desktop]
   p=subprocess.run(['pgrep','-u',str(g.uid()),'-x',expected],capture_output=True,text=True)
   if p.returncode==0:return sid
  except AssertionError:pass
  time.sleep(.5)
 raise AssertionError('no active native graphical session')
def prepare(dm):
 assert dm in CONFIG
 run('systemctl','restart','fic-g2d-recovery.timer')
 for name in CONFIG:subprocess.run(['systemctl','stop',name],capture_output=True)
 subprocess.run(['loginctl','terminate-user',g.USER],capture_output=True)
 deadline=time.monotonic()+45
 while True:
  rows=subprocess.run(['ps','-u',str(g.uid()),'-o','stat='],capture_output=True,text=True).stdout.splitlines()
  if not any(row.strip() and not row.strip().startswith('Z') for row in rows):break
  assert time.monotonic()<deadline,'old fixture user-manager did not stop';time.sleep(.5)
 desktop=CONFIG[dm]
 g.write(g.B/'desktop',desktop)
 g.write(g.B/'dm',dm)
 g.write(Path('/var/lib/AccountsService/users')/g.USER,
         '[User]\nSession='+desktop+'\nXSession='+desktop+'\nLanguage=en_US.UTF-8\nSystemAccount=false\n')
 # Notify AccountsService synchronously; rewriting its backing file alone can
 # leave GDM using the cached previous DE. Also keep the user's legacy selector
 # consistent, then verify the actual desktop process after login.
 for method,value in [('SetSession',desktop),('SetXSession',desktop),('SetSessionType','x11')]:
  run('busctl','call','org.freedesktop.Accounts',f'/org/freedesktop/Accounts/User{g.uid()}',
      'org.freedesktop.Accounts.User',method,'s',value)
 home=Path('/home')/g.USER
 g.write(home/'.dmrc','[Desktop]\nSession='+desktop+'\nLanguage=en_US.UTF-8\n')
 os.chown(home/'.dmrc',g.uid(),g.uid())

 if dm=='sddm':
  p=Path('/var/lib/sddm/state.conf')
  if not (g.B/'sddm-state.captured').exists():
   if p.exists():(g.B/'sddm-state.original').write_bytes(p.read_bytes())
   (g.B/'sddm-state.captured').touch()
  g.write(p,'[Last]\nSession=/usr/share/xsessions/'+desktop+'.desktop\nUser='+g.USER+'\n',0o644)
 elif dm=='lightdm':
  p=Path('/etc/lightdm/lightdm.conf.d/99-fic-g2d.conf');p.parent.mkdir(parents=True,exist_ok=True)
  g.write(p,'[Seat:*]\nuser-session=xfce\ngreeter-hide-users=true\ngreeter-show-manual-login=true\n',0o644)
 else:
  p=Path('/etc/gdm3/daemon.conf');s=p.read_text()
  if '#WaylandEnable=false' in s:s=s.replace('#WaylandEnable=false','WaylandEnable=false')
  else:assert 'WaylandEnable=false' in s
  p.write_text(s)
 run('systemctl','start',dm);time.sleep(6)
 return screen(dm+'-greeter')

def select_subject(dm):
 text=screen(dm+'-subject')
 if dm=='sddm':
  deadline=time.monotonic()+20
  while g.USER not in text:
   assert time.monotonic()<deadline,'native SDDM subject not proven'
   time.sleep(1);text=screen(dm+'-subject')
 if dm=='lightdm':
  g.type_text(g.USER);g.input_keys([28]);time.sleep(2)
  text=screen(dm+'-password')
 elif dm=='gdm':
  g.x11_environment()
  from PIL import Image,ImageOps
  image=Image.open(g.OUT/(dm+'-subject.png'))
  enlarged=g.OUT/(dm+'-subject-ocr.png')
  ImageOps.grayscale(image).resize((image.width*3,image.height*3)).save(enlarged)
  tsv=subprocess.check_output(['tesseract',str(enlarged),'stdout','-l','eng','--psm','11','tsv'],text=True,stderr=subprocess.DEVNULL)
  matches=[]
  for line in tsv.splitlines()[1:]:
   a=line.split('\t')
   if len(a)==12 and a[11].strip().lower()==g.USER:
    x,y,w,h=map(int,a[6:10]);matches.append(((x+w//2)//3,(y+h//2)//3))
  assert len(matches)==1,'native GDM subject not uniquely visible'
  run('xdotool','mousemove',str(matches[0][0]),str(matches[0][1]),'click','1');time.sleep(2)
  text=screen(dm+'-password')
 assert g.USER in text,'native fixture subject not proven'

def login(dm,wrong=False,badotp=False,allow=True):
 fixture=json.loads(g.STORE.read_text())
 if time.time()%30>24:time.sleep(31-time.time()%30)
 password='invalidpassword' if wrong else fixture['password']
 code=f'{(g.otp_value(fixture)+(17 if badotp else 0))%1000000:06}'
 if dm=='sddm':g.type_text(password+code);g.input_keys([28])
 else:
  g.type_text(password);g.input_keys([28]);time.sleep(2)
  if not wrong:
   text=screen(dm+'-initial-otp')
   assert 'verificat' in text or 'code' in text,'actual OTP prompt not observed'
   g.type_text(code);g.input_keys([28])
 if allow:return wait_active()
 time.sleep(8)
 try:g.active()
 except AssertionError:return None
 raise AssertionError('failed credentials unexpectedly created a session')

def main():
 action=sys.argv[1]
 if action=='prepare':prepare(sys.argv[2])
 elif action=='select':select_subject((g.B/'dm').read_text())
 elif action=='login':
  dm=(g.B/'dm').read_text();sid=login(dm,wrong='--wrong' in sys.argv,badotp='--badotp' in sys.argv,allow='--deny' not in sys.argv)
  print(json.dumps(dict(sid=sid,state=state())))
 elif action=='otp':
  text=screen('gdm-paused-otp');assert 'verificat' in text or 'code' in text,'actual OTP prompt not proven'
  fixture=json.loads(g.STORE.read_text())
  g.type_text(f'{g.otp_value(fixture):06}');g.input_keys([28])
  print(json.dumps(dict(sid=wait_active(),state=state())))
 elif action=='snapshot':print(json.dumps(dict(sid=g.active(),state=state())))
 elif action=='driver':print(driver(*sys.argv[2:]))
 elif action=='lock':
  g.active()
  if not g.locked():g.call('Lock')
  time.sleep(2);assert g.locked()
  g.input_keys([42]);time.sleep(.5);screen('native-locked')
 else:raise ValueError(action)
if __name__=='__main__':main()
